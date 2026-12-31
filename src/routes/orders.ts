import { Router } from "express";
import crypto from "node:crypto";
import path from "node:path";
import fs from "node:fs";
import multer from "multer";
import { env, round2 } from "../config/env";
import { AuthenticatedRequest, requireUserAuth } from "../middleware/auth";
import { orderCreateLimiter } from "../middleware/security";
import { OrderModel, type IOrder } from "../models/Order";
import {
  calculateFixedCommission,
  expireStalePendingOrders,
  rejectOrderAtomic,
  verifyAndCreditOrderAtomic,
} from "../services/settlementService";
import {
  checkGatewayUtr,
  createGatewayPayInOrder,
  isMerchantGatewayConfigured,
  queryGatewayPayIn,
  submitGatewayUtr,
} from "../services/merchantGateway";
import {
  getObjectFromR2,
  isR2Configured,
  uploadBufferToR2,
} from "../services/r2Storage";
import { hasValidImageMagicBytes } from "../services/channelProofService";
import {
  configCache,
  invalidateUserCaches,
  ordersCache,
  proofImageCache,
} from "../utils/cache";
import { extractDeviceTelemetry } from "../utils/deviceFingerprint";

export const ordersRouter = Router();

const uploadProof = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 }, // 5 MB max
  fileFilter: (_req, file, cb) => {
    const okMime = ["image/jpeg", "image/png", "image/webp"].includes(file.mimetype);
    if (!okMime) {
      cb(new Error("Only JPG, PNG, or WEBP payment screenshots are allowed."));
      return;
    }
    cb(null, true);
  },
});

ordersRouter.get("/config", (_req, res) => {
  res.setHeader("Cache-Control", "public, max-age=60");
  const cached = configCache.get("orders_config");
  if (cached) {
    res.json({ success: true, code: 200, data: cached });
    return;
  }

  const data = {
    fixedCommissionPercent: env.rates.fixedCommissionPercent,
    usdtEnabled: env.gateway.usdtEnabled,
    minOrderInr: env.gateway.minOrderInr,
    maxOrderInr: env.gateway.maxOrderInr,
    minWithdrawInr: env.gateway.minWithdrawInr,
    maxWithdrawInr: env.gateway.maxWithdrawInr,
    maxPendingOrders: env.gateway.maxPendingOrders,
    maxPendingWithdrawals: env.gateway.maxPendingWithdrawals,
    maxBanksPerUser: env.gateway.maxBanksPerUser,
    usdtNetwork: env.gateway.usdtNetwork,
  };
  configCache.set("orders_config", data);
  res.json({ success: true, code: 200, data });
});

ordersRouter.use(requireUserAuth);

ordersRouter.get("/", async (req: AuthenticatedRequest, res) => {
  const uid = req.user!.uid;
  const expireCutoffMs = Date.now() - env.gateway.orderExpireMinutes * 60_000;
  const cached = ordersCache.get(uid) as Array<{ status?: string; createdAt?: string | Date }> | undefined;
  const hasExpiredCachedItem = Boolean(
    cached?.some(
      (o) =>
        (o.status === "PENDING" || o.status === "VERIFYING") &&
        o.createdAt &&
        new Date(o.createdAt).getTime() <= expireCutoffMs
    )
  );

  if (cached && !hasExpiredCachedItem) {
    res.json({ success: true, code: 200, data: cached });
    return;
  }

  await expireStalePendingOrders(uid);
  const list = await OrderModel.find({ userId: uid })
    .sort({ createdAt: -1 })
    .limit(100)
    .lean();
  ordersCache.set(uid, list);
  res.json({ success: true, code: 200, data: list });
});

ordersRouter.post("/", orderCreateLimiter, async (req: AuthenticatedRequest, res) => {
  const assetType = String(req.body?.assetType || "INR").toUpperCase();
  const rawAmt = Number(req.body?.amount);

  if (assetType !== "INR" && assetType !== "USDT") {
    res.status(400).json({ success: false, code: 400, error: "Invalid assetType" });
    return;
  }
  if (assetType === "USDT" && !env.gateway.usdtEnabled) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "USDT orders are currently unavailable. Please use INR orders.",
    });
    return;
  }
  if (
    !Number.isFinite(rawAmt) ||
    rawAmt < env.gateway.minOrderInr ||
    rawAmt > env.gateway.maxOrderInr
  ) {
    res.status(400).json({
      success: false,
      code: 400,
      error: `Amount must be between ₹${env.gateway.minOrderInr} and ₹${env.gateway.maxOrderInr}.`,
    });
    return;
  }

  const uid = req.user!.uid;
  await expireStalePendingOrders(uid);

  const pendingCount = await OrderModel.countDocuments({
    userId: uid,
    status: "PENDING",
  });
  if (pendingCount >= env.gateway.maxPendingOrders) {
    res.status(400).json({
      success: false,
      code: 400,
      error: `Maximum ${env.gateway.maxPendingOrders} unpaid pending orders allowed at once. Complete your pending order first.`,
    });
    return;
  }

  const payAmount = round2(rawAmt);
  const { commissionPercent, commissionAmount, totalWalletCredit } =
    calculateFixedCommission(payAmount);
  // Alphanumeric 22-char orderNo fits Merchant Gateway String(10,35) rule
  const orderNo = `ZK${assetType}${Date.now()}${crypto
    .randomBytes(2)
    .toString("hex")
    .toUpperCase()}`;

  const telemetry = extractDeviceTelemetry(req);
  let upiId = env.gateway.fallbackUpiId;
  let qrData =
    assetType === "INR"
      ? `upi://pay?pa=${encodeURIComponent(upiId)}&pn=${encodeURIComponent(
          env.gateway.fallbackUpiName
        )}&am=${payAmount.toFixed(2)}&cu=INR&tn=${encodeURIComponent(orderNo)}`
      : env.gateway.usdtAddress;
  let gatewayCodeUrl: string | null = null;

  if (assetType === "INR" && isMerchantGatewayConfigured()) {
    try {
      const liveGw = await createGatewayPayInOrder({
        orderNo,
        payAmount,
      });
      upiId = liveGw.upiId;
      qrData = liveGw.qrData;
      gatewayCodeUrl = liveGw.codeUrl;
    } catch {
      res.status(503).json({
        success: false,
        code: 503,
        error: "Payment channel is temporarily busy. Please try again in a moment.",
      });
      return;
    }
  }

  const order = await OrderModel.create({
    orderNo,
    userId: uid,
    assetType,
    payAmount,
    commissionPercent,
    commissionAmount,
    totalWalletCredit,
    gatewayUpiId: upiId,
    gatewayQrData: qrData,
    gatewayCodeUrl,
    usdtAddress: env.gateway.usdtAddress,
    usdtNetwork: env.gateway.usdtNetwork,
    status: "PENDING",
    ipAddress: telemetry.clientIp,
    deviceId: telemetry.deviceId,
  });

  invalidateUserCaches(uid);
  const safeOrder = order.toObject();
  delete safeOrder.gatewayCodeUrl;
  delete safeOrder.screenshotKey;
  res.status(201).json({ success: true, code: 201, data: safeOrder });
});

ordersRouter.post(
  "/:id/submit-proof",
  orderCreateLimiter,
  uploadProof.single("screenshot"),
  async (req: AuthenticatedRequest, res) => {
    const uid = req.user!.uid;
    const utr = String(req.body?.utr || "").trim();
    if (!/^[A-Za-z0-9]{8,40}$/.test(utr)) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Valid UTR / Transaction reference (8–40 alphanumeric chars) is required.",
      });
      return;
    }
    if (!req.file || !req.file.buffer) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Payment proof screenshot image is required.",
      });
      return;
    }

    const detectedMime = hasValidImageMagicBytes(req.file.buffer);
    if (!detectedMime) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Invalid image file. Upload a genuine JPG, PNG, or WEBP screenshot.",
      });
      return;
    }

    const order = await OrderModel.findOne({
      _id: req.params.id,
      userId: uid,
    });
    if (!order) {
      res.status(404).json({ success: false, code: 404, error: "Order not found." });
      return;
    }
    if (order.status !== "PENDING") {
      res.status(400).json({
        success: false,
        code: 400,
        error: `Order is already in ${order.status} state.`,
      });
      return;
    }

    const expireCutoffMs = Date.now() - env.gateway.orderExpireMinutes * 60_000;
    if (order.createdAt.getTime() <= expireCutoffMs) {
      await expireStalePendingOrders(uid);
      res.status(400).json({
        success: false,
        code: 400,
        error: `This order expired after ${env.gateway.orderExpireMinutes} minutes. Please create a new order.`,
      });
      return;
    }

    // Global UTR duplicate check across ALL users before uploading to R2
    const dupUtr = await OrderModel.findOne({ utr }).lean();
    if (dupUtr) {
      res.status(409).json({
        success: false,
        code: 409,
        error: "This UTR has already been submitted on another order.",
      });
      return;
    }

    // Verify with live gateway if UTR is already bound to another merchant order
    if (isMerchantGatewayConfigured()) {
      try {
        const utrCheck = await checkGatewayUtr(utr);
        if (
          utrCheck.ok &&
          utrCheck.bound &&
          utrCheck.bindOrderNo &&
          utrCheck.bindOrderNo !== order.orderNo
        ) {
          res.status(409).json({
            success: false,
            code: 409,
            error: "This UTR is already linked to another payment.",
          });
          return;
        }
      } catch {
        // Proceed cleanly and let submitGatewayUtr + webhook verify
      }
    }

    const ext = req.file.mimetype === "image/png" ? "png" : req.file.mimetype === "image/webp" ? "webp" : "jpg";
    const fileToken = `${Date.now()}_${crypto.randomBytes(6).toString("hex")}.${ext}`;
    const objectKey = `${env.r2.keyPrefix}/${uid}/${order._id}_${fileToken}`;

    let storedToR2 = false;
    if (isR2Configured()) {
      try {
        await uploadBufferToR2({
          key: objectKey,
          body: req.file.buffer,
          contentType: req.file.mimetype,
        });
        order.screenshotKey = objectKey;
        storedToR2 = true;
      } catch {
        // Fallback cleanly to local disk + RAM cache so R2 issues never block paying users from submitting UTR
        storedToR2 = false;
      }
    }
    if (!storedToR2) {
      const localDir = path.resolve(process.cwd(), "uploads", "proofs");
      fs.mkdirSync(localDir, { recursive: true });
      const fileName = `proof_${order._id}_${fileToken}`;
      fs.writeFileSync(path.join(localDir, fileName), req.file.buffer);
      order.screenshotKey = `local:${fileName}`;
    }

    // Never expose raw Cloudflare R2 bucket/URL — serve only via authenticated backend proxy
    order.screenshotUrl = `/api/orders/${order._id}/proof-image`;
    order.screenshotStorage = storedToR2 ? "r2" : "local";
    order.utr = utr;
    order.utrSubmittedAt = new Date();
    order.status = "VERIFYING";
    await order.save();

    if (isMerchantGatewayConfigured()) {
      void submitGatewayUtr({ orderNo: order.orderNo, utr }).catch(() => {});
    }

    proofImageCache.set(String(order._id), {
      buffer: req.file.buffer,
      contentType: req.file.mimetype,
    });
    invalidateUserCaches(uid);

    const safeOrder = order.toObject();
    delete safeOrder.screenshotKey;
    delete safeOrder.screenshotStorage;
    delete safeOrder.gatewayCodeUrl;
    res.json({ success: true, code: 200, data: safeOrder });
  }
);

const orderSyncThrottle = new Map<string, number>();
const orderUtrResubmitThrottle = new Map<string, number>();

/**
 * Active order status sync: queries Merchant Gateway `/api/payIn/query` (max once per 3s/order),
 * retries `chargeUtr` for delayed bank UTRs, and auto-expires stale 30-min orders cleanly.
 */
ordersRouter.post("/:id/sync-status", async (req: AuthenticatedRequest, res) => {
  const uid = req.user!.uid;
  const order = await OrderModel.findOne({ _id: req.params.id, userId: uid });
  if (!order) {
    res.status(404).json({ success: false, code: 404, error: "Order not found." });
    return;
  }

  const now = Date.now();
  const orderIdStr = String(order._id);
  const lastHit = orderSyncThrottle.get(orderIdStr) ?? 0;
  if (
    (order.status === "PENDING" || order.status === "VERIFYING") &&
    isMerchantGatewayConfigured() &&
    now - lastHit >= 3000
  ) {
    orderSyncThrottle.set(orderIdStr, now);
    if (orderSyncThrottle.size > 5000) orderSyncThrottle.clear();

    try {
      const q = await queryGatewayPayIn(order.orderNo);
      if (q.orderState === "1" && q.verifiedSign) {
        await verifyAndCreditOrderAtomic({
          orderNo: order.orderNo,
          utr: q.businessNo,
          actualPaidAmount: q.amount,
          gatewayOrderId: q.businessNo,
          gatewayFee: q.totalFee,
        });
      } else if (q.orderState === "2" || q.orderState === "4") {
        await rejectOrderAtomic({
          orderNo: order.orderNo,
          reason: "Payment failed or expired at gateway",
          gatewayOrderId: q.businessNo,
        });
      } else if (
        order.status === "VERIFYING" &&
        order.utr &&
        now - order.createdAt.getTime() <= 5 * 60_000
      ) {
        const lastResubmit = orderUtrResubmitThrottle.get(orderIdStr) ?? 0;
        if (now - lastResubmit >= 10_000) {
          orderUtrResubmitThrottle.set(orderIdStr, now);
          if (orderUtrResubmitThrottle.size > 5000) orderUtrResubmitThrottle.clear();
          void submitGatewayUtr({ orderNo: order.orderNo, utr: order.utr }).catch(() => {});
        }
      }
    } catch {
      // Transient gateway timeout does not fail status lookup
    }
  }

  // Enforce 30-min auto-expiry if still unpaid after gateway check
  if (
    now - order.createdAt.getTime() >=
    env.gateway.orderExpireMinutes * 60_000
  ) {
    await expireStalePendingOrders(uid);
  }

  const latest = await OrderModel.findOne({ _id: req.params.id, userId: uid }).lean();
  res.json({ success: true, code: 200, data: latest });
});

/**
 * Private authenticated screenshot viewer:
 * Only the owning user can stream their payment screenshot; bucket & keys stay 100% hidden.
 */
ordersRouter.get("/:id/proof-image", async (req: AuthenticatedRequest, res) => {
  const uid = req.user!.uid;
  const order = await OrderModel.findOne({ _id: req.params.id, userId: uid })
    .select("+screenshotKey userId screenshotUrl")
    .lean<IOrder | null>();

  if (!order || (!order.screenshotKey && !order.screenshotUrl)) {
    res.status(404).json({ success: false, code: 404, error: "Screenshot not found." });
    return;
  }

  const orderId = String(order._id);
  const cached = proofImageCache.get(orderId);
  if (cached) {
    res.setHeader("Content-Type", cached.contentType);
    res.setHeader("Cache-Control", "private, max-age=300");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.send(cached.buffer);
    return;
  }

  const key = order.screenshotKey || "";
  if (key.startsWith("local:")) {
    const fileName = key.slice(6);
    const fullPath = path.resolve(process.cwd(), "uploads", "proofs", fileName);
    if (!fs.existsSync(fullPath)) {
      res.status(404).json({ success: false, code: 404, error: "File not found." });
      return;
    }
    const buf = fs.readFileSync(fullPath);
    res.setHeader("Content-Type", "image/jpeg");
    res.setHeader("Cache-Control", "private, max-age=300");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.send(buf);
    return;
  }

  if (key && isR2Configured()) {
    try {
      const obj = await getObjectFromR2(key);
      proofImageCache.set(orderId, obj);
      res.setHeader("Content-Type", obj.contentType);
      res.setHeader("Cache-Control", "private, max-age=300");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.send(obj.buffer);
      return;
    } catch {
      res.status(404).json({ success: false, code: 404, error: "Image unavailable." });
      return;
    }
  }

  res.status(404).json({ success: false, code: 404, error: "Screenshot not found." });
});

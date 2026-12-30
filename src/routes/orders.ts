import { Router } from "express";
import crypto from "node:crypto";
import path from "node:path";
import fs from "node:fs";
import multer from "multer";
import { env, round2 } from "../config/env";
import { AuthenticatedRequest, requireUserAuth } from "../middleware/auth";
import { orderCreateLimiter } from "../middleware/security";
import { OrderModel } from "../models/Order";
import { calculateFixedCommission } from "../services/settlementService";
import { extractDeviceTelemetry } from "../utils/deviceFingerprint";

export const ordersRouter = Router();

const uploadDir = path.resolve(process.cwd(), "uploads", "proofs");
fs.mkdirSync(uploadDir, { recursive: true });

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, uploadDir),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const safeExt = [".jpg", ".jpeg", ".png", ".webp"].includes(ext) ? ext : ".jpg";
    cb(null, `proof_${Date.now()}_${crypto.randomBytes(6).toString("hex")}${safeExt}`);
  },
});

const uploadProof = multer({
  storage,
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
  res.json({
    success: true,
    code: 200,
    data: {
      fixedCommissionPercent: env.rates.fixedCommissionPercent,
      minOrderInr: env.gateway.minOrderInr,
      maxOrderInr: env.gateway.maxOrderInr,
      minWithdrawInr: env.gateway.minWithdrawInr,
      maxWithdrawInr: env.gateway.maxWithdrawInr,
      usdtNetwork: env.gateway.usdtNetwork,
    },
  });
});

ordersRouter.use(requireUserAuth);

ordersRouter.get("/", async (req: AuthenticatedRequest, res) => {
  const list = await OrderModel.find({ userId: req.user!.uid })
    .sort({ createdAt: -1 })
    .limit(100);
  res.json({ success: true, code: 200, data: list });
});

ordersRouter.post("/", orderCreateLimiter, async (req: AuthenticatedRequest, res) => {
  const assetType = String(req.body?.assetType || "INR").toUpperCase();
  const rawAmt = Number(req.body?.amount);

  if (assetType !== "INR" && assetType !== "USDT") {
    res.status(400).json({ success: false, code: 400, error: "Invalid assetType" });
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

  const payAmount = round2(rawAmt);
  const { commissionPercent, commissionAmount, totalWalletCredit } =
    calculateFixedCommission(payAmount);
  const orderNo = `ZK-${assetType}-${Date.now().toString().slice(-6)}${crypto
    .randomBytes(2)
    .toString("hex")
    .toUpperCase()}`;

  const telemetry = extractDeviceTelemetry(req);
  const upiId = env.gateway.fallbackUpiId;
  const qrData =
    assetType === "INR"
      ? `upi://pay?pa=${encodeURIComponent(upiId)}&pn=${encodeURIComponent(
          env.gateway.fallbackUpiName
        )}&am=${payAmount.toFixed(2)}&cu=INR&tn=${encodeURIComponent(orderNo)}`
      : env.gateway.usdtAddress;

  const order = await OrderModel.create({
    orderNo,
    userId: req.user!.uid,
    assetType,
    payAmount,
    commissionPercent,
    commissionAmount,
    totalWalletCredit,
    gatewayUpiId: upiId,
    gatewayQrData: qrData,
    usdtAddress: env.gateway.usdtAddress,
    usdtNetwork: env.gateway.usdtNetwork,
    status: "PENDING",
    ipAddress: telemetry.clientIp,
    deviceId: telemetry.deviceId,
  });

  res.status(201).json({ success: true, code: 201, data: order });
});

ordersRouter.post(
  "/:id/submit-proof",
  uploadProof.single("screenshot"),
  async (req: AuthenticatedRequest, res) => {
    const utr = String(req.body?.utr || "").trim();
    if (!/^[A-Za-z0-9]{8,40}$/.test(utr)) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Valid UTR / Transaction reference (8–40 alphanumeric chars) is required.",
      });
      return;
    }
    if (!req.file) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Payment proof screenshot image is required.",
      });
      return;
    }

    const order = await OrderModel.findOne({
      _id: req.params.id,
      userId: req.user!.uid,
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

    // Global UTR duplicate check across ALL users
    const dupUtr = await OrderModel.findOne({ utr });
    if (dupUtr) {
      res.status(409).json({
        success: false,
        code: 409,
        error: "This UTR has already been submitted on another order.",
      });
      return;
    }

    order.utr = utr;
    order.screenshotUrl = `/uploads/proofs/${req.file.filename}`;
    order.status = "VERIFYING";
    await order.save();

    res.json({ success: true, code: 200, data: order });
  }
);

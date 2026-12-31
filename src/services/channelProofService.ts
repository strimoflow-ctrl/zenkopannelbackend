import fs from "node:fs";
import path from "node:path";
import mongoose from "mongoose";
import { env } from "../config/env";
import { OrderModel, type IOrder } from "../models/Order";
import { UserModel, type IUser } from "../models/User";
import { WithdrawalModel, type IWithdrawal } from "../models/Withdrawal";
import { proofImageCache } from "../utils/cache";
import { getObjectFromR2, isR2Configured } from "./r2Storage";
import {
  buildBuyProofCaption,
  buildWithdrawalProofCaption,
  renderWithdrawalProofPng,
} from "./proofCardGenerator";
import { sendTelegramPhotoBuffer } from "../bot/telegramBot";

const MAX_QUEUE_LEN = 25;
const WITHDRAW_COOLDOWN_MS = 15 * 60_000;
const BUY_COOLDOWN_MS = 10 * 60_000;
const MAX_WITHDRAW_PROOFS_24H = 2;
const MAX_BUY_PROOFS_24H = 3;

const userWithdrawCooldown = new Map<string, number>();
const userBuyCooldown = new Map<string, number>();
const globalPostTimestamps: number[] = [];

interface QueuedChannelPost {
  run: () => Promise<void>;
}

const channelQueue: QueuedChannelPost[] = [];
let queueDraining = false;
let lastChannelPostAt = 0;

export function hasValidImageMagicBytes(
  buf: Buffer
): "image/jpeg" | "image/png" | "image/webp" | null {
  if (!buf || buf.byteLength < 12) return null;
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png";
  }
  // WEBP: "RIFF" .... "WEBP"
  if (
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

function pruneTimestamps(now: number): void {
  while (
    globalPostTimestamps.length > 0 &&
    globalPostTimestamps[0] < now - 3600_000
  ) {
    globalPostTimestamps.shift();
  }
  if (userWithdrawCooldown.size > 10_000) userWithdrawCooldown.clear();
  if (userBuyCooldown.size > 10_000) userBuyCooldown.clear();
}

export function canEnqueueGlobalChannelPost(nowMs = Date.now()): boolean {
  pruneTimestamps(nowMs);
  if (channelQueue.length >= MAX_QUEUE_LEN) return false;
  return globalPostTimestamps.length < env.telegram.channelMaxPerHour;
}

export function canUserPostChannelProof(params: {
  kind: "withdraw" | "buy";
  userId: string;
  nowMs?: number;
}): boolean {
  const now = params.nowMs ?? Date.now();
  if (!canEnqueueGlobalChannelPost(now)) return false;

  const map = params.kind === "withdraw" ? userWithdrawCooldown : userBuyCooldown;
  const minGap = params.kind === "withdraw" ? WITHDRAW_COOLDOWN_MS : BUY_COOLDOWN_MS;
  const lastAt = map.get(params.userId) ?? 0;
  if (now - lastAt < minGap) return false;

  map.set(params.userId, now);
  return true;
}

function enqueueChannelPost(task: () => Promise<void>): boolean {
  const now = Date.now();
  if (!canEnqueueGlobalChannelPost(now)) return false;
  globalPostTimestamps.push(now);
  channelQueue.push({ run: task });

  if (!queueDraining) {
    void drainChannelQueue();
  }
  return true;
}

async function drainChannelQueue(): Promise<void> {
  if (queueDraining) return;
  queueDraining = true;
  const minGapMs = env.telegram.channelMinGapSeconds * 1000;

  try {
    while (channelQueue.length > 0) {
      const elapsed = Date.now() - lastChannelPostAt;
      if (lastChannelPostAt > 0 && elapsed < minGapMs) {
        await new Promise((r) => setTimeout(r, minGapMs - elapsed));
      }
      const next = channelQueue.shift();
      if (!next) break;
      lastChannelPostAt = Date.now();
      await next.run().catch(() => {});
    }
  } finally {
    queueDraining = false;
  }
}

export async function loadOrderScreenshotBuffer(
  order: Pick<IOrder, "_id" | "screenshotKey">
): Promise<{ buffer: Buffer; contentType: string } | null> {
  const orderId = String(order._id);
  const cached = proofImageCache.get(orderId);
  if (cached) return cached;

  const fullOrder = order.screenshotKey
    ? order
    : await OrderModel.findById(order._id).select("+screenshotKey").lean<IOrder | null>();
  const key = fullOrder?.screenshotKey || "";
  if (!key) return null;

  if (key.startsWith("local:")) {
    const fileName = key.slice(6);
    const fullPath = path.resolve(process.cwd(), "uploads", "proofs", fileName);
    if (!fs.existsSync(fullPath)) return null;
    const buffer = fs.readFileSync(fullPath);
    const mime = hasValidImageMagicBytes(buffer) || "image/jpeg";
    return { buffer, contentType: mime };
  }

  if (isR2Configured()) {
    try {
      const obj = await getObjectFromR2(key);
      proofImageCache.set(orderId, obj);
      return obj;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Posts a verified withdrawal proof PNG card to @Zenkopays IMMEDIATELY when a real user
 * submits a legitimate withdrawal (so bulk admin approvals later don't spam the channel).
 * Protected against hackers with verified-order backing, per-user cooldowns, and a global queue.
 */
export async function triggerWithdrawalProofPost(
  withdrawal: IWithdrawal
): Promise<boolean> {
  if (!env.telegram.botToken || !env.telegram.proofsChatId) return false;
  if (withdrawal.proofPostedAt || withdrawal.status === "REJECTED") return false;
  if (withdrawal.amount < env.gateway.minWithdrawInr) return false;

  if (mongoose.connection.readyState === 1) {
    const user = await UserModel.findOne({ uid: withdrawal.userId }).lean<IUser | null>();
    if (!user || user.status !== "ACTIVE") return false;
    if (user.totalCommissionEarned < env.gateway.minWithdrawCommissionInr) return false;

    const hasRealOrder = await OrderModel.exists({
      userId: withdrawal.userId,
      status: "VERIFIED",
    });
    if (!hasRealOrder) return false;

    const since24h = new Date(Date.now() - 24 * 3600_000);
    const recent24hPosts = await WithdrawalModel.countDocuments({
      userId: withdrawal.userId,
      proofPostedAt: { $gte: since24h },
    });
    if (recent24hPosts >= MAX_WITHDRAW_PROOFS_24H) return false;
  }

  if (!canUserPostChannelProof({ kind: "withdraw", userId: withdrawal.userId })) {
    return false;
  }

  // Atomic claim so concurrent calls cannot double-post
  if (mongoose.connection.readyState === 1) {
    const claimed = await WithdrawalModel.updateOne(
      { _id: withdrawal._id, proofPostedAt: null },
      { $set: { proofPostedAt: new Date() } }
    );
    if (claimed.modifiedCount === 0) return false;
  }

  const fallbackRef = `IMPS${withdrawal.withdrawNo.replace(/[^A-Z0-9]/gi, "").slice(-6)}`;
  const proofInput = {
    withdrawNo: withdrawal.withdrawNo,
    amount: withdrawal.amount,
    accountHolder: withdrawal.bankSnapshot.accountHolder,
    bankName: withdrawal.bankSnapshot.bankName,
    accountNumber: withdrawal.bankSnapshot.accountNumberFull,
    ifscCode: withdrawal.bankSnapshot.ifscCode,
    bankUtr: withdrawal.bankUtr || fallbackRef,
    settledAt: withdrawal.settledAt ?? withdrawal.createdAt ?? new Date(),
  };

  return enqueueChannelPost(async () => {
    const pngBuffer = renderWithdrawalProofPng(proofInput);
    const caption = buildWithdrawalProofCaption(proofInput);
    const res = await sendTelegramPhotoBuffer({
      chatId: env.telegram.proofsChatId,
      photoBuffer: pngBuffer,
      filename: `${withdrawal.withdrawNo}_proof.png`,
      contentType: "image/png",
      caption,
      parseMode: "Markdown",
      replyMarkup: {
        inline_keyboard: [
          [
            {
              text: "📲 Download Zenko App",
              url: `https://t.me/${env.telegram.botUsername}?start=proof`,
            },
          ],
        ],
      },
    });
    const msgId = Number(res?.message_id || 0);
    if (msgId > 0 && mongoose.connection.readyState === 1) {
      await WithdrawalModel.updateOne(
        { _id: withdrawal._id },
        { $set: { proofChannelMsgId: msgId } }
      );
    }
  });
}

/**
 * Posts a VERIFIED Buy order's real uploaded screenshot + clear Buyer Name + XX-masked Phone
 * to @Zenkopays. Unpaid / unverified orders are NEVER posted so hackers cannot spam fake images.
 */
export async function triggerBuyProofPost(order: IOrder): Promise<boolean> {
  if (!env.telegram.botToken || !env.telegram.proofsChatId) return false;
  if (order.status !== "VERIFIED" || order.proofPostedAt) return false;
  if (!order.screenshotUrl && !order.screenshotKey) return false;

  const user =
    mongoose.connection.readyState === 1
      ? await UserModel.findOne({ uid: order.userId }).lean<IUser | null>()
      : null;
  if (!user || user.status !== "ACTIVE") return false;

  const since24h = new Date(Date.now() - 24 * 3600_000);
  const recent24hBuyPosts = await OrderModel.countDocuments({
    userId: order.userId,
    proofPostedAt: { $gte: since24h },
  });
  if (recent24hBuyPosts >= MAX_BUY_PROOFS_24H) return false;

  if (!canUserPostChannelProof({ kind: "buy", userId: order.userId })) {
    return false;
  }

  const img = await loadOrderScreenshotBuffer(order);
  if (!img) return false;
  const validMime = hasValidImageMagicBytes(img.buffer);
  if (!validMime) return false;

  const claimed = await OrderModel.updateOne(
    { _id: order._id, proofPostedAt: null },
    { $set: { proofPostedAt: new Date() } }
  );
  if (claimed.modifiedCount === 0) return false;

  const ext = validMime === "image/png" ? "png" : validMime === "image/webp" ? "webp" : "jpg";
  const caption = buildBuyProofCaption({
    orderNo: order.orderNo,
    buyerName: user.name,
    buyerPhone: user.phone,
    payAmount: order.payAmount,
    commissionAmount: order.commissionAmount,
    totalWalletCredit: order.totalWalletCredit,
    utr: order.utr || "VERIFIED",
    verifiedAt: order.verifiedAt ?? new Date(),
  });

  return enqueueChannelPost(async () => {
    const res = await sendTelegramPhotoBuffer({
      chatId: env.telegram.proofsChatId,
      photoBuffer: img.buffer,
      filename: `${order.orderNo}_buy_proof.${ext}`,
      contentType: validMime,
      caption,
      parseMode: "Markdown",
      replyMarkup: {
        inline_keyboard: [
          [
            {
              text: "📲 Download Zenko App",
              url: `https://t.me/${env.telegram.botUsername}?start=buy_proof`,
            },
          ],
        ],
      },
    });
    const msgId = Number(res?.message_id || 0);
    if (msgId > 0) {
      await OrderModel.updateOne(
        { _id: order._id },
        { $set: { proofChannelMsgId: msgId } }
      );
    }
  });
}

export function resetChannelProofStateForTests(): void {
  userWithdrawCooldown.clear();
  userBuyCooldown.clear();
  globalPostTimestamps.length = 0;
  channelQueue.length = 0;
  lastChannelPostAt = 0;
}

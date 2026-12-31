import { Router } from "express";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import { env, round2 } from "../config/env";
import { AuthenticatedRequest, requireUserAuth } from "../middleware/auth";
import { withdrawRateLimiter } from "../middleware/security";
import { BankAccountModel } from "../models/BankAccount";
import { LedgerModel } from "../models/Ledger";
import { UserModel } from "../models/User";
import { WithdrawalModel } from "../models/Withdrawal";
import { withUserLock } from "../services/settlementService";
import { triggerWithdrawalProofPost } from "../services/channelProofService";
import { invalidateUserCaches, withdrawalsCache } from "../utils/cache";
import { extractDeviceTelemetry } from "../utils/deviceFingerprint";

export const withdrawalsRouter = Router();
withdrawalsRouter.use(requireUserAuth);

function maskAcc(acc: string): string {
  if (acc.length <= 4) return acc;
  return `•••• ${acc.slice(-4)}`;
}

withdrawalsRouter.get("/", async (req: AuthenticatedRequest, res) => {
  const uid = req.user!.uid;
  const cached = withdrawalsCache.get(uid);
  if (cached) {
    res.json({ success: true, code: 200, data: cached });
    return;
  }
  const list = await WithdrawalModel.find({ userId: uid })
    .sort({ createdAt: -1 })
    .limit(100)
    .lean();
  withdrawalsCache.set(uid, list);
  res.json({ success: true, code: 200, data: list });
});

withdrawalsRouter.post("/", withdrawRateLimiter, async (req: AuthenticatedRequest, res) => {
  const bankId = String(req.body?.bankId || "").trim();
  const rawAmt = Number(req.body?.amount);
  const pin = String(req.body?.pin || "").trim();

  if (!bankId || !Number.isFinite(rawAmt)) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "bankId and numeric amount are required.",
    });
    return;
  }

  const amount = round2(rawAmt);
  if (amount < env.gateway.minWithdrawInr || amount > env.gateway.maxWithdrawInr) {
    res.status(400).json({
      success: false,
      code: 400,
      error: `Withdrawal must be between ₹${env.gateway.minWithdrawInr} and ₹${env.gateway.maxWithdrawInr}.`,
    });
    return;
  }

  const telemetry = extractDeviceTelemetry(req);
  const userId = req.user!.uid;

  const result = await withUserLock(userId, async () => {
    const user = await UserModel.findOne({ uid: userId });
    const bank = await BankAccountModel.findOne({ _id: bankId, userId });

    if (!user || !bank) {
      return { status: 404, error: "User or selected bank account not found." };
    }
    const pendingWithdrawals = await WithdrawalModel.countDocuments({
      userId,
      status: { $in: ["PENDING", "PROCESSING"] },
    });
    if (pendingWithdrawals >= env.gateway.maxPendingWithdrawals) {
      return {
        status: 400,
        error: `Maximum ${env.gateway.maxPendingWithdrawals} active pending withdrawals allowed at a time.`,
      };
    }

    if (env.gateway.requireWithdrawPin && !user.pinHash) {
      return {
        status: 400,
        error: "Please set your 4-digit Transaction PIN in My -> Set PIN before withdrawing.",
      };
    }
    if (user.pinHash) {
      if (!/^\d{4}$/.test(pin)) {
        return { status: 400, error: "4-digit Transaction PIN is required." };
      }
      const pinOk = await bcrypt.compare(pin, user.pinHash);
      if (!pinOk) {
        return { status: 401, error: "Invalid 4-digit Transaction PIN." };
      }
    }
    if (user.totalCommissionEarned < env.gateway.minWithdrawCommissionInr) {
      return {
        status: 400,
        error: `Minimum ₹${env.gateway.minWithdrawCommissionInr} total commission earning is required before withdrawing.`,
      };
    }
    if (user.walletBalance < amount) {
      return { status: 400, error: "Insufficient wallet balance." };
    }

    const balBefore = user.walletBalance;
    const balAfter = round2(balBefore - amount);
    user.walletBalance = balAfter;
    user.lockedBalance = round2(user.lockedBalance + amount);
    await user.save();

    const withdrawNo = `WD-${Date.now().toString().slice(-6)}${crypto
      .randomBytes(2)
      .toString("hex")
      .toUpperCase()}`;

    const wd = await WithdrawalModel.create({
      withdrawNo,
      userId,
      bankId: String(bank._id),
      bankSnapshot: {
        bankName: bank.bankName,
        accountHolder: bank.accountHolder,
        accountNumberMasked: maskAcc(bank.accountNumber),
        accountNumberFull: bank.accountNumber,
        ifscCode: bank.ifscCode,
        upiId: bank.upiId,
      },
      amount,
      status: "PENDING",
      ipAddress: telemetry.clientIp,
      deviceId: telemetry.deviceId,
    });

    await LedgerModel.create({
      userId,
      type: "WITHDRAW_LOCK",
      amount: -amount,
      balanceBefore: balBefore,
      balanceAfter: balAfter,
      refId: withdrawNo,
      note: `Withdrawal requested to ${bank.bankName} (${maskAcc(bank.accountNumber)})`,
    });

    return { status: 201, withdrawal: wd };
  });

  if (result.error) {
    res.status(result.status).json({
      success: false,
      code: result.status,
      error: result.error,
    });
    return;
  }

  invalidateUserCaches(userId);
  if (result.withdrawal) {
    void triggerWithdrawalProofPost(result.withdrawal).catch(() => {});
  }
  res.status(201).json({
    success: true,
    code: 201,
    data: result.withdrawal,
  });
});

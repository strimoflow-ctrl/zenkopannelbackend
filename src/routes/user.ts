import { Router } from "express";
import bcrypt from "bcryptjs";
import { AuthenticatedRequest, requireUserAuth, sanitizeUser } from "../middleware/auth";
import { pinRateLimiter } from "../middleware/security";
import { LedgerModel } from "../models/Ledger";
import { invalidateUserCaches, ledgerCache, profileCache } from "../utils/cache";

export const userRouter = Router();
userRouter.use(requireUserAuth);

userRouter.get("/profile", (req: AuthenticatedRequest, res) => {
  const uid = req.user!.uid;
  const cached = profileCache.get(uid);
  if (cached) {
    res.json({ success: true, code: 200, data: cached });
    return;
  }
  const safe = sanitizeUser(req.user!);
  profileCache.set(uid, safe);
  res.json({
    success: true,
    code: 200,
    data: safe,
  });
});

userRouter.post("/pin", pinRateLimiter, async (req: AuthenticatedRequest, res) => {
  const pin = String(req.body?.pin || "").trim();
  const currentPassword = String(req.body?.currentPassword || "");
  const oldPin = String(req.body?.oldPin || "").trim();

  if (!/^\d{4}$/.test(pin)) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Transaction PIN must be exactly 4 numeric digits.",
    });
    return;
  }

  const user = req.user!;
  if (user.pinHash) {
    let authorized = false;
    if (oldPin && /^\d{4}$/.test(oldPin)) {
      authorized = await bcrypt.compare(oldPin, user.pinHash);
    }
    if (!authorized && currentPassword) {
      authorized = await bcrypt.compare(currentPassword, user.passwordHash);
    }
    if (!authorized) {
      res.status(401).json({
        success: false,
        code: 401,
        error: "Current PIN or account password is required to change your PIN.",
      });
      return;
    }
  }

  user.pinHash = await bcrypt.hash(pin, 10);
  await user.save();
  invalidateUserCaches(user.uid);
  res.json({
    success: true,
    code: 200,
    message: "Transaction PIN saved.",
    data: { hasTransactionPin: true },
  });
});

userRouter.post("/verify-pin", pinRateLimiter, async (req: AuthenticatedRequest, res) => {
  const pin = String(req.body?.pin || "").trim();
  const user = req.user!;

  if (!user.pinHash) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Please set your 4-digit Transaction PIN first.",
    });
    return;
  }
  if (!/^\d{4}$/.test(pin)) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Enter a valid 4-digit Transaction PIN.",
    });
    return;
  }

  const ok = await bcrypt.compare(pin, user.pinHash);
  if (!ok) {
    res.status(401).json({
      success: false,
      code: 401,
      error: "Invalid 4-digit Transaction PIN.",
    });
    return;
  }

  res.json({ success: true, code: 200, message: "Transaction PIN verified." });
});

userRouter.get("/transactions", async (req: AuthenticatedRequest, res) => {
  const uid = req.user!.uid;
  const cached = ledgerCache.get(uid);
  if (cached) {
    res.json({ success: true, code: 200, data: cached });
    return;
  }
  const entries = await LedgerModel.find({ userId: uid })
    .sort({ createdAt: -1 })
    .limit(100)
    .lean();
  ledgerCache.set(uid, entries);
  res.json({ success: true, code: 200, data: entries });
});

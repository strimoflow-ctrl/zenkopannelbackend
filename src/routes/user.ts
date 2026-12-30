import { Router } from "express";
import bcrypt from "bcryptjs";
import { AuthenticatedRequest, requireUserAuth, sanitizeUser } from "../middleware/auth";
import { pinRateLimiter } from "../middleware/security";
import { LedgerModel } from "../models/Ledger";

export const userRouter = Router();
userRouter.use(requireUserAuth);

userRouter.get("/profile", (req: AuthenticatedRequest, res) => {
  res.json({
    success: true,
    code: 200,
    data: sanitizeUser(req.user!),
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
  const entries = await LedgerModel.find({ userId: req.user!.uid })
    .sort({ createdAt: -1 })
    .limit(100);
  res.json({ success: true, code: 200, data: entries });
});

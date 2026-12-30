import { Router } from "express";
import bcrypt from "bcryptjs";
import { AuthenticatedRequest, requireUserAuth, sanitizeUser } from "../middleware/auth";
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

userRouter.post("/pin", async (req: AuthenticatedRequest, res) => {
  const pin = String(req.body?.pin || "").trim();
  if (!/^\d{4}$/.test(pin)) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Transaction PIN must be exactly 4 numeric digits.",
    });
    return;
  }

  const user = req.user!;
  user.pinHash = await bcrypt.hash(pin, 10);
  await user.save();
  res.json({ success: true, code: 200, message: "Transaction PIN saved." });
});

userRouter.get("/transactions", async (req: AuthenticatedRequest, res) => {
  const entries = await LedgerModel.find({ userId: req.user!.uid })
    .sort({ createdAt: -1 })
    .limit(100);
  res.json({ success: true, code: 200, data: entries });
});

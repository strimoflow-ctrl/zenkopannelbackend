import { Router } from "express";
import bcrypt from "bcryptjs";
import { AuthenticatedRequest, requireUserAuth, sanitizeUser } from "../middleware/auth";
import { LedgerModel } from "../models/Ledger";
import { UserModel } from "../models/User";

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

userRouter.get("/team", async (req: AuthenticatedRequest, res) => {
  const uid = req.user!.uid;
  const [l1Count, l2Count, l3Count, bonusAgg] = await Promise.all([
    UserModel.countDocuments({ l1Upline: uid }),
    UserModel.countDocuments({ l2Upline: uid }),
    UserModel.countDocuments({ l3Upline: uid }),
    LedgerModel.find({ userId: uid, type: "REFERRAL_BONUS" }).limit(100),
  ]);

  let l1Commission = 0;
  let l2Commission = 0;
  let l3Commission = 0;
  for (const entry of bonusAgg) {
    if (entry.note.includes("Level 1")) l1Commission += entry.amount;
    else if (entry.note.includes("Level 2")) l2Commission += entry.amount;
    else if (entry.note.includes("Level 3")) l3Commission += entry.amount;
  }

  res.json({
    success: true,
    code: 200,
    data: {
      refCode: req.user!.refCode,
      l1Count,
      l2Count,
      l3Count,
      totalMembers: l1Count + l2Count + l3Count,
      l1Commission,
      l2Commission,
      l3Commission,
      totalBonus: req.user!.totalReferralBonus,
    },
  });
});

userRouter.get("/transactions", async (req: AuthenticatedRequest, res) => {
  const entries = await LedgerModel.find({ userId: req.user!.uid })
    .sort({ createdAt: -1 })
    .limit(100);
  res.json({ success: true, code: 200, data: entries });
});

import { Router } from "express";
import { env } from "../config/env";
import { AuthenticatedRequest, requireUserAuth } from "../middleware/auth";
import { bankRateLimiter } from "../middleware/security";
import { BankAccountModel } from "../models/BankAccount";
import { banksCache, invalidateUserCaches } from "../utils/cache";

export const bankRouter = Router();
bankRouter.use(requireUserAuth);

bankRouter.get("/", async (req: AuthenticatedRequest, res) => {
  const uid = req.user!.uid;
  const cached = banksCache.get(uid);
  if (cached) {
    res.json({ success: true, code: 200, data: cached });
    return;
  }
  const banks = await BankAccountModel.find({ userId: uid })
    .sort({ isPrimary: -1, createdAt: -1 })
    .lean();
  banksCache.set(uid, banks);
  res.json({ success: true, code: 200, data: banks });
});

bankRouter.post("/", bankRateLimiter, async (req: AuthenticatedRequest, res) => {
  const userId = req.user!.uid;
  const bankName = String(req.body?.bankName || "").trim();
  const accountHolder = String(req.body?.accountHolder || "").trim().toUpperCase();
  const accountNumber = String(req.body?.accountNumber || "").trim();
  const ifscCode = String(req.body?.ifscCode || "").trim().toUpperCase();
  const upiId = String(req.body?.upiId || "").trim();

  if (bankName.length < 2 || !/^[A-Za-z ]{2,60}$/.test(accountHolder)) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Valid Bank Name and Account Holder (letters & spaces) required.",
    });
    return;
  }
  if (!/^\d{9,18}$/.test(accountNumber)) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Account number must be 9 to 18 digits.",
    });
    return;
  }
  if (!/^[A-Z]{4}0[A-Z0-9]{6}$/.test(ifscCode)) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Invalid 11-character IFSC code.",
    });
    return;
  }
  if (!/^[\w.\-]{2,}@[a-zA-Z]{2,}$/.test(upiId)) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Valid UPI ID is required (e.g. name@okaxis).",
    });
    return;
  }

  const count = await BankAccountModel.countDocuments({ userId });
  if (count >= env.gateway.maxBanksPerUser) {
    res.status(400).json({
      success: false,
      code: 400,
      error: `Maximum ${env.gateway.maxBanksPerUser} bank accounts allowed. Delete an old bank first.`,
    });
    return;
  }

  const existing = await BankAccountModel.findOne({ userId, accountNumber });
  if (existing) {
    res.status(409).json({
      success: false,
      code: 409,
      error: "This bank account is already linked.",
    });
    return;
  }

  const created = await BankAccountModel.create({
    userId,
    bankName,
    accountHolder,
    accountNumber,
    ifscCode,
    upiId,
    isPrimary: count === 0,
  });

  invalidateUserCaches(userId);
  res.status(201).json({ success: true, code: 201, data: created });
});

bankRouter.put("/:id/primary", bankRateLimiter, async (req: AuthenticatedRequest, res) => {
  const userId = req.user!.uid;
  const target = await BankAccountModel.findOne({ _id: req.params.id, userId });
  if (!target) {
    res.status(404).json({ success: false, code: 404, error: "Bank account not found." });
    return;
  }

  await BankAccountModel.updateMany({ userId }, { $set: { isPrimary: false } });
  target.isPrimary = true;
  await target.save();
  invalidateUserCaches(userId);
  res.json({ success: true, code: 200, data: target });
});

bankRouter.delete("/:id", bankRateLimiter, async (req: AuthenticatedRequest, res) => {
  const userId = req.user!.uid;
  const deleted = await BankAccountModel.findOneAndDelete({ _id: req.params.id, userId });
  if (!deleted) {
    res.status(404).json({ success: false, code: 404, error: "Bank account not found." });
    return;
  }
  if (deleted.isPrimary) {
    const nextBank = await BankAccountModel.findOne({ userId }).sort({ createdAt: 1 });
    if (nextBank) {
      nextBank.isPrimary = true;
      await nextBank.save();
    }
  }
  invalidateUserCaches(userId);
  res.json({ success: true, code: 200, message: "Bank account removed." });
});

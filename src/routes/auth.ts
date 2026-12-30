import { Router } from "express";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { env } from "../config/env";
import { UserModel } from "../models/User";
import { BannedIpModel } from "../models/BannedIp";
import { SecurityLogModel } from "../models/Ledger";
import { authRateLimiter, markIpBannedInCache } from "../middleware/security";
import {
  AuthenticatedRequest,
  requireUserAuth,
  sanitizeUser,
} from "../middleware/auth";
import { extractDeviceTelemetry } from "../utils/deviceFingerprint";

export const authRouter = Router();

/**
 * POST /api/auth/signup (NO OTP, No Referral System)
 * Users can create multiple accounts normally, while automated script/burst spam
 * from the same IP within a short window triggers automatic IP ban!
 */
authRouter.post("/signup", authRateLimiter, async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const phone = String(req.body?.phone || "").trim();
  const password = String(req.body?.password || "");
  const confirmPassword = String(req.body?.confirmPassword || "");

  const telemetry = extractDeviceTelemetry(req);

  if (name.length < 2 || name.length > 80) {
    res.status(400).json({ success: false, code: 400, error: "Valid full name is required." });
    return;
  }
  if (!/^[6-9]\d{9}$/.test(phone)) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Valid 10-digit Indian mobile number is required.",
    });
    return;
  }
  if (password.length < 6 || password.length > 72) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Password must be between 6 and 72 characters.",
    });
    return;
  }
  if (password !== confirmPassword) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Passwords do not match.",
    });
    return;
  }

  const existingPhone = await UserModel.findOne({ phone });
  if (existingPhone) {
    res.status(409).json({
      success: false,
      code: 409,
      error: "An account with this phone number already exists.",
    });
    return;
  }

  // Smart Script / Spam Detection by IP & Time Window -> Auto-Ban IP if abusive!
  const burstSince = new Date(
    Date.now() - env.security.spamBurstWindowMinutes * 60 * 1000
  );
  const burstCount = await UserModel.countDocuments({
    signupIp: telemetry.clientIp,
    createdAt: { $gte: burstSince },
  });

  const since24h = new Date(Date.now() - 24 * 3600 * 1000);
  const count24h = await UserModel.countDocuments({
    signupIp: telemetry.clientIp,
    createdAt: { $gte: since24h },
  });

  if (
    burstCount >= env.security.maxSignupsPerIpBurst ||
    count24h >= env.security.maxSignupsPerIp24h
  ) {
    const expiresAt = new Date(Date.now() + env.security.ipBanHours * 3600 * 1000);
    const reason =
      burstCount >= env.security.maxSignupsPerIpBurst
        ? `Script/burst signup spam (${burstCount} accounts in ${env.security.spamBurstWindowMinutes}m)`
        : `Daily IP signup spam (${count24h} accounts in 24h)`;

    await BannedIpModel.findOneAndUpdate(
      { ip: telemetry.clientIp },
      {
        ip: telemetry.clientIp,
        reason,
        signupBurstCount: Math.max(burstCount, count24h),
        bannedAt: new Date(),
        expiresAt,
      },
      { upsert: true, new: true }
    );
    markIpBannedInCache(telemetry.clientIp, reason, expiresAt.getTime());

    await SecurityLogModel.create({
      phone,
      event: "IP_AUTO_BANNED_SPAM_SIGNUP",
      ip: telemetry.clientIp,
      deviceId: telemetry.deviceId,
      deviceModel: telemetry.deviceModel,
      deviceFingerprint: telemetry.deviceFingerprint,
      detail: reason,
    });

    res.status(403).json({
      success: false,
      code: 403,
      error: "Suspicious automated signup activity detected. Your IP has been blocked.",
    });
    return;
  }

  const uid = `usr_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`;
  const passwordHash = await bcrypt.hash(password, 12);

  const user = await UserModel.create({
    uid,
    name,
    phone,
    passwordHash,
    refCode: `ZK${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
    signupIp: telemetry.clientIp,
    lastLoginIp: telemetry.clientIp,
    deviceId: telemetry.deviceId,
    deviceFingerprint: telemetry.deviceFingerprint,
    deviceModel: `${telemetry.deviceManufacturer} ${telemetry.deviceModel}`.trim(),
    deviceManufacturer: telemetry.deviceManufacturer,
    osVersion: telemetry.osVersion,
    appVersion: telemetry.appVersion,
    ipHistory: [telemetry.clientIp],
    deviceHistory: [
      {
        deviceId: telemetry.deviceId,
        deviceModel: telemetry.deviceModel,
        osVersion: telemetry.osVersion,
        ip: telemetry.clientIp,
        seenAt: new Date(),
      },
    ],
  });

  await SecurityLogModel.create({
    userId: user.uid,
    phone: user.phone,
    event: "SIGNUP_SUCCESS",
    ip: telemetry.clientIp,
    deviceId: telemetry.deviceId,
    deviceModel: user.deviceModel,
    deviceFingerprint: telemetry.deviceFingerprint,
    detail: "User registered cleanly",
  });

  const token = jwt.sign({ uid: user.uid, role: "USER" }, env.jwtSecret, {
    expiresIn: "30d",
  });

  res.status(201).json({
    success: true,
    code: 201,
    data: { token, user: sanitizeUser(user) },
  });
});

/**
 * POST /api/auth/login (NO OTP, Allows Reinstall/New Device Smoothly)
 */
authRouter.post("/login", authRateLimiter, async (req, res) => {
  const phone = String(req.body?.phone || "").trim();
  const password = String(req.body?.password || "");
  const telemetry = extractDeviceTelemetry(req);

  if (!/^[6-9]\d{9}$/.test(phone) || !password) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "Valid 10-digit phone number and password are required.",
    });
    return;
  }

  const user = await UserModel.findOne({ phone });
  if (!user) {
    res.status(401).json({
      success: false,
      code: 401,
      error: "Invalid phone number or password.",
    });
    return;
  }

  if (user.status === "BANNED" || user.status === "FROZEN") {
    res.status(403).json({
      success: false,
      code: 403,
      error: `Account is ${user.status}. Contact support.`,
    });
    return;
  }

  if (user.lockUntil && user.lockUntil.getTime() > Date.now()) {
    const mins = Math.ceil((user.lockUntil.getTime() - Date.now()) / 60000);
    res.status(429).json({
      success: false,
      code: 429,
      error: `Account temporarily locked due to failed logins. Retry in ${mins} min.`,
    });
    return;
  }

  const valid = await bcrypt.compare(password, user.passwordHash);
  if (!valid) {
    user.failedLoginAttempts += 1;
    if (user.failedLoginAttempts >= 5) {
      user.lockUntil = new Date(Date.now() + 15 * 60 * 1000);
      await SecurityLogModel.create({
        userId: user.uid,
        phone: user.phone,
        event: "LOGIN_ACCOUNT_LOCKED",
        ip: telemetry.clientIp,
        deviceId: telemetry.deviceId,
        deviceModel: telemetry.deviceModel,
        deviceFingerprint: telemetry.deviceFingerprint,
        detail: "5 consecutive wrong passwords",
      });
    }
    await user.save();
    res.status(401).json({
      success: false,
      code: 401,
      error: "Invalid phone number or password.",
    });
    return;
  }

  // Smooth device update on reinstall or device switch (log silently, never block valid user!)
  if (telemetry.deviceId && user.deviceId && telemetry.deviceId !== user.deviceId) {
    await SecurityLogModel.create({
      userId: user.uid,
      phone: user.phone,
      event: "DEVICE_UPDATED_ON_LOGIN",
      ip: telemetry.clientIp,
      deviceId: telemetry.deviceId,
      deviceModel: telemetry.deviceModel,
      deviceFingerprint: telemetry.deviceFingerprint,
      detail: `Device updated from ${user.deviceId} to ${telemetry.deviceId}`,
    });
  }

  user.failedLoginAttempts = 0;
  user.lockUntil = null;
  user.lastLoginIp = telemetry.clientIp;
  if (!user.ipHistory.includes(telemetry.clientIp)) {
    user.ipHistory = [telemetry.clientIp, ...user.ipHistory].slice(0, 20);
  }
  if (telemetry.deviceId) {
    user.deviceId = telemetry.deviceId;
    user.deviceFingerprint = telemetry.deviceFingerprint;
    user.deviceModel = `${telemetry.deviceManufacturer} ${telemetry.deviceModel}`.trim();
    user.osVersion = telemetry.osVersion;
  }
  user.deviceHistory = [
    {
      deviceId: telemetry.deviceId,
      deviceModel: telemetry.deviceModel,
      osVersion: telemetry.osVersion,
      ip: telemetry.clientIp,
      seenAt: new Date(),
    },
    ...user.deviceHistory,
  ].slice(0, 15);
  await user.save();

  const token = jwt.sign({ uid: user.uid, role: "USER" }, env.jwtSecret, {
    expiresIn: "30d",
  });

  res.json({
    success: true,
    code: 200,
    data: { token, user: sanitizeUser(user) },
  });
});

authRouter.post("/change-password", requireUserAuth, async (req: AuthenticatedRequest, res) => {
  const currentPassword = String(req.body?.currentPassword || "");
  const newPassword = String(req.body?.newPassword || "");
  const confirmPassword = String(req.body?.confirmPassword || "");

  if (newPassword.length < 6 || newPassword !== confirmPassword) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "New password must be >= 6 chars and match confirmation.",
    });
    return;
  }

  const user = req.user!;
  const ok = await bcrypt.compare(currentPassword, user.passwordHash);
  if (!ok) {
    res.status(401).json({
      success: false,
      code: 401,
      error: "Current password is incorrect.",
    });
    return;
  }

  user.passwordHash = await bcrypt.hash(newPassword, 12);
  await user.save();
  res.json({ success: true, code: 200, message: "Password updated successfully." });
});

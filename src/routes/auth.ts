import { Router } from "express";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { env } from "../config/env";
import { UserModel } from "../models/User";
import { SecurityLogModel } from "../models/Ledger";
import { authRateLimiter } from "../middleware/security";
import {
  AuthenticatedRequest,
  requireUserAuth,
  sanitizeUser,
} from "../middleware/auth";
import { extractDeviceTelemetry } from "../utils/deviceFingerprint";

export const authRouter = Router();

function generateRefCode(): string {
  return `ZK${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
}

/**
 * POST /api/auth/signup (NO OTP)
 * Required: name, phone, password, confirmPassword
 * Collected silently (zero Android permissions): IP, deviceId, deviceModel, osVersion, fingerprint
 * Enforces anti-fake & anti-duplicate rules: 1 account per phone, device limit, IP 24h velocity limit
 */
authRouter.post("/signup", authRateLimiter, async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const phone = String(req.body?.phone || "").trim();
  const password = String(req.body?.password || "");
  const confirmPassword = String(req.body?.confirmPassword || "");
  const inviteCode = String(req.body?.inviteCode || "").trim().toUpperCase();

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

  // Anti-duplicate device guard
  if (telemetry.deviceId) {
    const deviceCount = await UserModel.countDocuments({
      $or: [
        { deviceId: telemetry.deviceId },
        { deviceFingerprint: telemetry.deviceFingerprint },
      ],
    });

    if (deviceCount >= env.security.maxAccountsPerDevice) {
      await SecurityLogModel.create({
        phone,
        event: "SIGNUP_BLOCKED_DUPLICATE_DEVICE",
        ip: telemetry.clientIp,
        deviceId: telemetry.deviceId,
        deviceModel: telemetry.deviceModel,
        deviceFingerprint: telemetry.deviceFingerprint,
        detail: `Blocked duplicate signup attempt on device (${deviceCount} existing)`,
      });
      res.status(409).json({
        success: false,
        code: 409,
        error: "Only one account is allowed per device. Please sign in to your existing account.",
      });
      return;
    }
  }

  // Anti-bot / anti-farm IP velocity guard (24h window)
  const since24h = new Date(Date.now() - 24 * 3600 * 1000);
  const ipSignups24h = await UserModel.countDocuments({
    signupIp: telemetry.clientIp,
    createdAt: { $gte: since24h },
  });
  if (ipSignups24h >= env.security.maxSignupsPerIp24h) {
    await SecurityLogModel.create({
      phone,
      event: "SIGNUP_BLOCKED_IP_LIMIT",
      ip: telemetry.clientIp,
      deviceId: telemetry.deviceId,
      deviceModel: telemetry.deviceModel,
      deviceFingerprint: telemetry.deviceFingerprint,
      detail: `IP 24h signup threshold exceeded (${ipSignups24h})`,
    });
    res.status(429).json({
      success: false,
      code: 429,
      error: "Too many accounts created from this network today.",
    });
    return;
  }

  // Resolve 3-level referral uplines if inviteCode provided
  let l1Upline: string | null = null;
  let l2Upline: string | null = null;
  let l3Upline: string | null = null;
  if (inviteCode) {
    const refUser = await UserModel.findOne({ refCode: inviteCode });
    if (refUser) {
      l1Upline = refUser.uid;
      l2Upline = refUser.l1Upline ?? null;
      l3Upline = refUser.l2Upline ?? null;
    }
  }

  const uid = `usr_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`;
  const passwordHash = await bcrypt.hash(password, 12);

  const user = await UserModel.create({
    uid,
    name,
    phone,
    passwordHash,
    refCode: generateRefCode(),
    referredBy: l1Upline,
    l1Upline,
    l2Upline,
    l3Upline,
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
    detail: "Account created without OTP",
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
 * POST /api/auth/login (NO OTP)
 * Phone Number + Password + brute-force 5-attempt lockout + IP/Device audit trail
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

  // Flag suspicious device switch if another device attempts login
  if (
    telemetry.deviceId &&
    user.deviceId &&
    telemetry.deviceId !== user.deviceId
  ) {
    if (!user.riskFlags.includes("DEVICE_SWITCH")) {
      user.riskFlags.push("DEVICE_SWITCH");
    }
    if (env.security.enforceStrictDeviceBinding) {
      await SecurityLogModel.create({
        userId: user.uid,
        phone: user.phone,
        event: "LOGIN_BLOCKED_NEW_DEVICE",
        ip: telemetry.clientIp,
        deviceId: telemetry.deviceId,
        deviceModel: telemetry.deviceModel,
        deviceFingerprint: telemetry.deviceFingerprint,
        detail: `Login attempted from unregistered device (expected ${user.deviceId})`,
      });
      res.status(403).json({
        success: false,
        code: 403,
        error: "Unrecognized device. Strict device binding is enabled for your security.",
      });
      return;
    }
  }

  user.failedLoginAttempts = 0;
  user.lockUntil = null;
  user.lastLoginIp = telemetry.clientIp;
  if (!user.ipHistory.includes(telemetry.clientIp)) {
    user.ipHistory = [telemetry.clientIp, ...user.ipHistory].slice(0, 20);
  }
  if (!user.deviceId && telemetry.deviceId) {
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

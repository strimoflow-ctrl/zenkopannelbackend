import { Router } from "express";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { env } from "../config/env";
import { UserModel } from "../models/User";
import { SecurityLogModel } from "../models/Ledger";
import {
  authRateLimiter,
  banIpOrSubnet,
  isGlobalSignupSurgeActive,
  issuePowChallenge,
  recordGlobalSignupAttempt,
  requireSignedAppClient,
  verifyPowSolution,
} from "../middleware/security";
import {
  AuthenticatedRequest,
  requireUserAuth,
  sanitizeUser,
} from "../middleware/auth";
import { extractDeviceTelemetry } from "../utils/deviceFingerprint";

export const authRouter = Router();

authRouter.get("/challenge", authRateLimiter, (req, res) => {
  const telemetry = extractDeviceTelemetry(req);
  const { challenge, difficulty } = issuePowChallenge(
    telemetry.clientIp,
    telemetry.ipSubnet
  );
  res.json({
    success: true,
    code: 200,
    data: { challenge, difficulty },
  });
});

/**
 * POST /api/auth/signup (NO OTP, No Referral System)
 * Multi-layer anti-spam protection against single-IP bursts AND multi-IP / rotating-proxy botnets:
 *  1) Signed App Integrity + anti-replay nonce check
 *  2) Single-IP burst & 24h auto-ban
 *  3) /24 IPv4 or /64 IPv6 subnet burst auto-ban (catches datacenter/proxy pools)
 *  4) DeviceId / Hardware Fingerprint cluster burst auto-ban (catches rotating IPs on 1 device/bot)
 *  5) Sequential phone / cloned-bot pattern & Global Surge PoW shield
 */
authRouter.post("/signup", authRateLimiter, requireSignedAppClient, async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const phone = String(req.body?.phone || "").trim();
  const password = String(req.body?.password || "");
  const confirmPassword = String(req.body?.confirmPassword || "");

  const telemetry = extractDeviceTelemetry(req);
  recordGlobalSignupAttempt();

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

  // Multi-IP Anti-Spam & Distributed Bot Protection
  const burstSince = new Date(
    Date.now() - env.security.spamBurstWindowMinutes * 60 * 1000
  );
  const since24h = new Date(Date.now() - 24 * 3600 * 1000);
  const phoneNum = Number(phone);
  const neighborPhones = [
    String(phoneNum - 2),
    String(phoneNum - 1),
    String(phoneNum + 1),
    String(phoneNum + 2),
  ];

  const [burstCount, count24h, subnetBurstCount, deviceBurstCount, sequentialCount, sameNameBurst] =
    await Promise.all([
      UserModel.countDocuments({
        signupIp: telemetry.clientIp,
        createdAt: { $gte: burstSince },
      }),
      UserModel.countDocuments({
        signupIp: telemetry.clientIp,
        createdAt: { $gte: since24h },
      }),
      UserModel.countDocuments({
        signupSubnet: telemetry.ipSubnet,
        createdAt: { $gte: burstSince },
      }),
      UserModel.countDocuments({
        $or: [
          { deviceId: telemetry.deviceId },
          { deviceFingerprint: telemetry.deviceFingerprint },
        ],
        createdAt: { $gte: burstSince },
      }),
      UserModel.countDocuments({
        phone: { $in: neighborPhones },
        createdAt: { $gte: burstSince },
      }),
      UserModel.countDocuments({
        name,
        createdAt: { $gte: burstSince },
      }),
    ]);

  const ipAbuse =
    burstCount >= env.security.maxSignupsPerIpBurst ||
    count24h >= env.security.maxSignupsPerIp24h;
  const subnetAbuse = subnetBurstCount >= env.security.maxSignupsPerSubnetBurst;
  const deviceAbuse = deviceBurstCount >= env.security.maxSignupsPerDeviceBurst;
  const distributedBotPattern = sequentialCount >= 2 || sameNameBurst >= 5;

  if (ipAbuse || subnetAbuse || deviceAbuse || distributedBotPattern) {
    let reason = `Script/burst signup spam (${burstCount} accounts in ${env.security.spamBurstWindowMinutes}m)`;
    if (subnetAbuse) {
      reason = `Rotating-proxy subnet spam (${subnetBurstCount} accounts from ${telemetry.ipSubnet})`;
      await banIpOrSubnet({
        target: telemetry.ipSubnet,
        scope: "subnet",
        reason,
        count: subnetBurstCount,
      });
    } else if (deviceAbuse) {
      reason = `Rotating-IP device spam (${deviceBurstCount} accounts from same device in ${env.security.spamBurstWindowMinutes}m)`;
    } else if (distributedBotPattern) {
      reason = `Distributed botnet pattern (seq=${sequentialCount}, cloneName=${sameNameBurst})`;
    } else if (count24h >= env.security.maxSignupsPerIp24h) {
      reason = `Daily IP signup spam (${count24h} accounts in 24h)`;
    }

    await banIpOrSubnet({
      target: telemetry.clientIp,
      scope: "ip",
      reason,
      count: Math.max(burstCount, count24h, subnetBurstCount, deviceBurstCount),
    });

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
      error: "Suspicious automated signup activity detected. Your IP/network has been blocked.",
    });
    return;
  }

  // Global Distributed Surge Shield (Rotating Residential IPs):
  // Require verified Proof-of-Work challenge when global signup velocity spikes or multi-proxy chain triggers
  if (isGlobalSignupSurgeActive() || (telemetry.hasProxyChain && burstCount >= 2)) {
    const powToken = String(req.headers["x-zenko-pow-token"] || "").trim();
    const powNonce = String(req.headers["x-zenko-pow-nonce"] || "").trim();
    const powOk = verifyPowSolution({
      challenge: powToken,
      nonce: powNonce,
      ip: telemetry.clientIp,
      subnet: telemetry.ipSubnet,
    });

    if (!powOk) {
      const issued = issuePowChallenge(telemetry.clientIp, telemetry.ipSubnet);
      res.status(428).json({
        success: false,
        code: 428,
        requirePow: true,
        challenge: issued.challenge,
        difficulty: issued.difficulty,
        error: "High traffic verification required. Retrying automatically...",
      });
      return;
    }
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
    signupSubnet: telemetry.ipSubnet,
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
authRouter.post("/login", authRateLimiter, requireSignedAppClient, async (req, res) => {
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

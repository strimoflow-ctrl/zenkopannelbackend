import { Router } from "express";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { env } from "../config/env";
import { UserModel } from "../models/User";
import { BankAccountModel } from "../models/BankAccount";
import { OrderModel } from "../models/Order";
import { WithdrawalModel } from "../models/Withdrawal";
import { SecurityLogModel } from "../models/Ledger";
import { invalidateUserCaches } from "../utils/cache";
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
  const passwordHash = await bcrypt.hash(password, 10);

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

  void SecurityLogModel.create({
    userId: user.uid,
    phone: user.phone,
    event: "SIGNUP_SUCCESS",
    ip: telemetry.clientIp,
    deviceId: telemetry.deviceId,
    deviceModel: user.deviceModel,
    deviceFingerprint: telemetry.deviceFingerprint,
    detail: "User registered cleanly",
  }).catch(() => {});

  const token = jwt.sign({ uid: user.uid, role: "USER" }, env.jwtSecret, {
    expiresIn: "30d",
  });

  res.status(201).json({
    success: true,
    code: 201,
    data: { token, user: sanitizeUser(user), banks: [], orders: [], withdrawals: [] },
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
    void SecurityLogModel.create({
      userId: user.uid,
      phone: user.phone,
      event: "DEVICE_UPDATED_ON_LOGIN",
      ip: telemetry.clientIp,
      deviceId: telemetry.deviceId,
      deviceModel: telemetry.deviceModel,
      deviceFingerprint: telemetry.deviceFingerprint,
      detail: `Device updated from ${user.deviceId} to ${telemetry.deviceId}`,
    }).catch(() => {});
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

  const [, banks, orders, withdrawals] = await Promise.all([
    user.save(),
    BankAccountModel.find({ userId: user.uid }).sort({ isPrimary: -1, createdAt: -1 }).lean(),
    OrderModel.find({ userId: user.uid }).sort({ createdAt: -1 }).limit(100).lean(),
    WithdrawalModel.find({ userId: user.uid }).sort({ createdAt: -1 }).limit(100).lean(),
  ]);
  invalidateUserCaches(user.uid);

  const token = jwt.sign({ uid: user.uid, role: "USER" }, env.jwtSecret, {
    expiresIn: "30d",
  });

  res.json({
    success: true,
    code: 200,
    data: { token, user: sanitizeUser(user), banks, orders, withdrawals },
  });
});

authRouter.post("/change-password", requireUserAuth, async (req: AuthenticatedRequest, res) => {
  const currentPassword = String(req.body?.currentPassword || "");
  const pin = String(req.body?.pin || "").trim();
  const newPassword = String(req.body?.newPassword || "");
  const confirmPassword = String(req.body?.confirmPassword || "");

  if (newPassword.length < 6 || newPassword.length > 72 || newPassword !== confirmPassword) {
    res.status(400).json({
      success: false,
      code: 400,
      error: "New password must be 6–72 chars and match confirmation.",
    });
    return;
  }

  const user = req.user!;
  if (pin) {
    if (!user.pinHash) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Transaction PIN is not set on this account.",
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
    const pinOk = await bcrypt.compare(pin, user.pinHash);
    if (!pinOk) {
      res.status(401).json({
        success: false,
        code: 401,
        error: "Incorrect 4-digit Transaction PIN.",
      });
      return;
    }
  } else {
    const ok = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!ok) {
      res.status(401).json({
        success: false,
        code: 401,
        error: "Current password is incorrect.",
      });
      return;
    }
  }

  user.passwordHash = await bcrypt.hash(newPassword, 10);
  await user.save();
  invalidateUserCaches(user.uid);

  const telemetry = extractDeviceTelemetry(req);
  void SecurityLogModel.create({
    userId: user.uid,
    phone: user.phone,
    event: pin ? "PASSWORD_CHANGED_VIA_PIN" : "PASSWORD_CHANGED",
    ip: telemetry.clientIp,
    deviceId: telemetry.deviceId,
    deviceModel: telemetry.deviceModel,
    deviceFingerprint: telemetry.deviceFingerprint,
    detail: "Authenticated password update",
  }).catch(() => {});

  res.json({ success: true, code: 200, message: "Password updated successfully." });
});

/**
 * Forgot Password Step 1: Check registered phone & whether 4-digit PIN exists
 */
authRouter.post(
  "/forgot-password/check",
  authRateLimiter,
  requireSignedAppClient,
  async (req, res) => {
    const phone = String(req.body?.phone || "").trim();
    if (!/^[6-9]\d{9}$/.test(phone)) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Enter a valid 10-digit Indian mobile number.",
      });
      return;
    }

    const user = await UserModel.findOne({ phone });
    if (!user) {
      res.status(404).json({
        success: false,
        code: 404,
        error: "No account found with this phone number.",
      });
      return;
    }
    if (user.status === "BANNED" || user.status === "FROZEN") {
      res.status(403).json({
        success: false,
        code: 403,
        error: `Account is ${user.status}.`,
      });
      return;
    }
    if (!user.pinHash) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "No 4-digit Transaction PIN is set on this account.",
      });
      return;
    }

    res.json({
      success: true,
      code: 200,
      data: { phone, pinRequired: true },
    });
  }
);

/**
 * Forgot Password Step 2: Verify 4-digit Transaction PIN (rate-limited + 5-strike lock)
 */
authRouter.post(
  "/forgot-password/verify-pin",
  authRateLimiter,
  requireSignedAppClient,
  async (req, res) => {
    const phone = String(req.body?.phone || "").trim();
    const pin = String(req.body?.pin || "").trim();
    const telemetry = extractDeviceTelemetry(req);

    if (!/^[6-9]\d{9}$/.test(phone) || !/^\d{4}$/.test(pin)) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Valid 10-digit phone number and 4-digit PIN are required.",
      });
      return;
    }

    const user = await UserModel.findOne({ phone });
    if (!user || !user.pinHash) {
      res.status(404).json({
        success: false,
        code: 404,
        error: "Account or Transaction PIN not found.",
      });
      return;
    }

    if (user.lockUntil && user.lockUntil.getTime() > Date.now()) {
      const mins = Math.ceil((user.lockUntil.getTime() - Date.now()) / 60000);
      res.status(429).json({
        success: false,
        code: 429,
        error: `Too many wrong attempts. Retry in ${mins} min.`,
      });
      return;
    }

    const pinOk = await bcrypt.compare(pin, user.pinHash);
    if (!pinOk) {
      user.failedLoginAttempts += 1;
      if (user.failedLoginAttempts >= 5) {
        user.lockUntil = new Date(Date.now() + 15 * 60 * 1000);
        await SecurityLogModel.create({
          userId: user.uid,
          phone: user.phone,
          event: "FORGOT_PWD_PIN_LOCKED",
          ip: telemetry.clientIp,
          deviceId: telemetry.deviceId,
          deviceModel: telemetry.deviceModel,
          deviceFingerprint: telemetry.deviceFingerprint,
          detail: "5 consecutive wrong PIN attempts during password reset",
        });
      }
      await user.save();
      res.status(401).json({
        success: false,
        code: 401,
        error: "Incorrect 4-digit Transaction PIN.",
      });
      return;
    }

    user.failedLoginAttempts = 0;
    user.lockUntil = null;
    await user.save();

    const resetToken = jwt.sign(
      { uid: user.uid, purpose: "PWD_RESET" },
      env.jwtSecret,
      { expiresIn: "5m" }
    );

    res.json({
      success: true,
      code: 200,
      data: { resetToken },
    });
  }
);

/**
 * Forgot Password Step 3: Reset password using short-lived verified resetToken
 */
authRouter.post(
  "/forgot-password/reset",
  authRateLimiter,
  requireSignedAppClient,
  async (req, res) => {
    const resetToken = String(req.body?.resetToken || "").trim();
    const newPassword = String(req.body?.newPassword || "");
    const confirmPassword = String(req.body?.confirmPassword || "");
    const telemetry = extractDeviceTelemetry(req);

    if (!resetToken) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Reset session expired. Please verify your PIN again.",
      });
      return;
    }
    if (newPassword.length < 6 || newPassword.length > 72) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Password must be between 6 and 72 characters.",
      });
      return;
    }
    if (newPassword !== confirmPassword) {
      res.status(400).json({
        success: false,
        code: 400,
        error: "Passwords do not match.",
      });
      return;
    }

    try {
      const decoded = jwt.verify(resetToken, env.jwtSecret) as {
        uid?: string;
        purpose?: string;
      };
      if (!decoded.uid || decoded.purpose !== "PWD_RESET") {
        res.status(401).json({
          success: false,
          code: 401,
          error: "Invalid reset token.",
        });
        return;
      }

      const user = await UserModel.findOne({ uid: decoded.uid });
      if (!user) {
        res.status(404).json({
          success: false,
          code: 404,
          error: "Account not found.",
        });
        return;
      }

      user.passwordHash = await bcrypt.hash(newPassword, 10);
      user.failedLoginAttempts = 0;
      user.lockUntil = null;
      await user.save();
      invalidateUserCaches(user.uid);

      void SecurityLogModel.create({
        userId: user.uid,
        phone: user.phone,
        event: "PASSWORD_RESET_VIA_PIN",
        ip: telemetry.clientIp,
        deviceId: telemetry.deviceId,
        deviceModel: telemetry.deviceModel,
        deviceFingerprint: telemetry.deviceFingerprint,
        detail: "Password reset via Transaction PIN verification",
      }).catch(() => {});

      res.json({
        success: true,
        code: 200,
        message: "Password updated successfully. You can now sign in.",
      });
    } catch {
      res.status(401).json({
        success: false,
        code: 401,
        error: "Reset session expired. Please verify your PIN again.",
      });
    }
  }
);

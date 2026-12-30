import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { env } from "../config/env";
import { UserModel, type IUser } from "../models/User";
import { extractDeviceTelemetry } from "../utils/deviceFingerprint";

export interface AuthenticatedRequest extends Request {
  user?: IUser;
}

export function sanitizeUser(u: IUser) {
  return {
    uid: u.uid,
    name: u.name,
    phone: u.phone,
    refCode: u.refCode,
    walletBalance: u.walletBalance,
    lockedBalance: u.lockedBalance,
    totalCommissionEarned: u.totalCommissionEarned,
    totalWithdrawn: u.totalWithdrawn,
    totalReferralBonus: u.totalReferralBonus,
    hasTransactionPin: Boolean(u.pinHash),
    status: u.status,
    deviceModel: u.deviceModel,
    lastLoginIp: u.lastLoginIp,
    createdAt: u.createdAt,
  };
}

export async function requireUserAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const header = req.headers.authorization;
  const token = header?.startsWith("Bearer ") ? header.slice(7).trim() : "";

  if (!token) {
    res.status(401).json({ success: false, code: 401, error: "Authentication required" });
    return;
  }

  try {
    const decoded = jwt.verify(token, env.jwtSecret) as { uid: string; role?: string };
    if (!decoded.uid || decoded.role !== "USER") {
      res.status(401).json({ success: false, code: 401, error: "Invalid session token" });
      return;
    }

    const user = await UserModel.findOne({ uid: decoded.uid });
    if (!user) {
      res.status(401).json({ success: false, code: 401, error: "Account not found" });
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

    // Strict device-binding check if enabled and client passes x-device-id
    const telemetry = extractDeviceTelemetry(req);
    if (
      env.security.enforceStrictDeviceBinding &&
      telemetry.deviceId &&
      user.deviceId &&
      telemetry.deviceId !== user.deviceId
    ) {
      res.status(403).json({
        success: false,
        code: 403,
        error: "Device mismatch detected. Please sign in again from your registered device.",
      });
      return;
    }

    req.user = user;
    next();
  } catch {
    res.status(401).json({ success: false, code: 401, error: "Invalid or expired token" });
  }
}

import type { NextFunction, Request, Response } from "express";
import { rateLimit } from "express-rate-limit";
import mongoose from "mongoose";
import { BannedIpModel, type IBannedIp } from "../models/BannedIp";
import { extractClientIp } from "../utils/deviceFingerprint";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

// Fast RAM cache for banned IPs (refreshes every 60s or when an IP is banned)
const bannedIpCache = new Map<string, { reason: string; expiresAt: number }>();

export function markIpBannedInCache(ip: string, reason: string, expiresAtMs: number): void {
  bannedIpCache.set(ip, { reason, expiresAt: expiresAtMs });
}

export async function blockBannedIps(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  if (req.path === "/health" || req.path === "/gateway/webhook") {
    next();
    return;
  }

  const ip = extractClientIp(req);
  const cached = bannedIpCache.get(ip);
  if (cached) {
    if (cached.expiresAt > Date.now()) {
      res.status(403).json({
        success: false,
        code: 403,
        error: "Your IP has been blocked due to suspicious automated activity.",
      });
      return;
    }
    bannedIpCache.delete(ip);
  }

  if (mongoose.connection.readyState === 1) {
    const dbBan = await BannedIpModel.findOne({ ip }).lean<IBannedIp | null>();
    if (dbBan) {
      const exp = dbBan.expiresAt ? new Date(dbBan.expiresAt).getTime() : Date.now() + 86400000;
      if (exp > Date.now()) {
        bannedIpCache.set(ip, { reason: dbBan.reason, expiresAt: exp });
        res.status(403).json({
          success: false,
          code: 403,
          error: "Your IP has been blocked due to suspicious automated activity.",
        });
        return;
      }
      await BannedIpModel.deleteOne({ ip });
    }
  }

  next();
}

function cleanObject(input: unknown, depth = 0): unknown {
  if (depth > 8 || input === null || typeof input !== "object") {
    return input;
  }
  if (Array.isArray(input)) {
    return input.map((item) => cleanObject(item, depth + 1));
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
    if (k.startsWith("$") || k.includes(".") || FORBIDDEN_KEYS.has(k)) {
      continue;
    }
    out[k] = cleanObject(v, depth + 1);
  }
  return out;
}

export function sanitizeNoSqlInput(req: Request, _res: Response, next: NextFunction): void {
  if (req.body && typeof req.body === "object") {
    req.body = cleanObject(req.body);
  }
  if (req.params && typeof req.params === "object") {
    for (const k of Object.keys(req.params)) {
      if (k.startsWith("$") || FORBIDDEN_KEYS.has(k)) {
        delete req.params[k];
      }
    }
  }
  next();
}

export const globalDdosLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  keyGenerator: (req) => extractClientIp(req),
  skip: (req) => req.path === "/gateway/webhook" || req.path === "/health",
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    code: 429,
    error: "Too many requests from your IP. Please slow down.",
  },
});

export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 25,
  keyGenerator: (req) => extractClientIp(req),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    code: 429,
    error: "Too many attempts. Please wait a few minutes.",
  },
});

export const orderCreateLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 20,
  keyGenerator: (req) => extractClientIp(req),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    code: 429,
    error: "Order creation rate limit exceeded. Wait a few minutes.",
  },
});

export const withdrawRateLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 8,
  keyGenerator: (req) => extractClientIp(req),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    code: 429,
    error: "Too many withdrawal attempts. Please wait before trying again.",
  },
});

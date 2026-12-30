import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import { rateLimit } from "express-rate-limit";
import mongoose from "mongoose";
import { env } from "../config/env";
import { BannedIpModel, type IBannedIp } from "../models/BannedIp";
import { SecurityLogModel } from "../models/Ledger";
import { extractClientIp, extractIpSubnet } from "../utils/deviceFingerprint";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

// Fast RAM cache for banned IPs & /24 or /64 subnets
const bannedIpCache = new Map<string, { reason: string; expiresAt: number }>();

// Anti-replay nonce cache: nonce -> expiresAtMs
const usedNonceCache = new Map<string, number>();

// Invalid signature strike tracker: ip -> { count, resetAt }
const sigStrikeCache = new Map<string, { count: number; resetAt: number }>();

// Global distributed signup sliding window (timestamps in ms over last 60s)
const globalSignupTimestamps: number[] = [];

// Used PoW challenge IDs to prevent sharing one solved PoW across rotating IPs
const usedPowCache = new Map<string, number>();

function pruneCaches(now: number): void {
  if (usedNonceCache.size > 5000) {
    for (const [k, exp] of usedNonceCache) {
      if (exp <= now) usedNonceCache.delete(k);
    }
  }
  if (usedPowCache.size > 2000) {
    for (const [k, exp] of usedPowCache) {
      if (exp <= now) usedPowCache.delete(k);
    }
  }
  if (sigStrikeCache.size > 2000) {
    for (const [k, v] of sigStrikeCache) {
      if (v.resetAt <= now) sigStrikeCache.delete(k);
    }
  }
  while (globalSignupTimestamps.length > 0 && globalSignupTimestamps[0] < now - 60_000) {
    globalSignupTimestamps.shift();
  }
}

export function markIpBannedInCache(ip: string, reason: string, expiresAtMs: number): void {
  bannedIpCache.set(ip, { reason, expiresAt: expiresAtMs });
}

export async function banIpOrSubnet(params: {
  target: string;
  scope: "ip" | "subnet";
  reason: string;
  count: number;
  hours?: number;
}): Promise<Date> {
  const hours = params.hours ?? env.security.ipBanHours;
  const expiresAt = new Date(Date.now() + hours * 3600 * 1000);
  markIpBannedInCache(params.target, params.reason, expiresAt.getTime());

  if (mongoose.connection.readyState === 1) {
    await BannedIpModel.findOneAndUpdate(
      { ip: params.target },
      {
        ip: params.target,
        scope: params.scope,
        reason: params.reason,
        signupBurstCount: params.count,
        bannedAt: new Date(),
        expiresAt,
      },
      { upsert: true, new: true }
    );
  }
  return expiresAt;
}

export function recordGlobalSignupAttempt(): number {
  const now = Date.now();
  pruneCaches(now);
  globalSignupTimestamps.push(now);
  return globalSignupTimestamps.length;
}

export function isGlobalSignupSurgeActive(): boolean {
  const now = Date.now();
  pruneCaches(now);
  return globalSignupTimestamps.length >= env.security.globalSignupsPerMinute;
}

export function computeClientRequestSignature(params: {
  method: string;
  path: string;
  ts: string;
  nonce: string;
  deviceId: string;
  secret?: string;
}): string {
  const payload = [
    params.method.toUpperCase(),
    params.path,
    params.ts,
    params.nonce,
    params.deviceId,
  ].join(":");
  return crypto
    .createHmac("sha256", params.secret ?? env.security.appIntegritySecret)
    .update(payload, "utf8")
    .digest("hex");
}

function hasLeadingZeroBits(buf: Buffer, bits: number): boolean {
  let remaining = bits;
  for (const byte of buf) {
    if (remaining <= 0) return true;
    if (remaining >= 8) {
      if (byte !== 0) return false;
      remaining -= 8;
    } else {
      const mask = (0xff << (8 - remaining)) & 0xff;
      return (byte & mask) === 0;
    }
  }
  return remaining <= 0;
}

export function issuePowChallenge(ip: string, subnet: string): {
  challenge: string;
  difficulty: number;
} {
  const id = crypto.randomBytes(8).toString("hex");
  const exp = Math.floor(Date.now() / 1000) + 180;
  const difficulty = env.security.powDifficultyBits;
  const core = `${id}|${exp}|${difficulty}|${subnet}`;
  const sig = crypto
    .createHmac("sha256", env.security.appIntegritySecret)
    .update(`${core}|${ip}`, "utf8")
    .digest("hex")
    .slice(0, 24);
  return { challenge: `${core}|${sig}`, difficulty };
}

export function verifyPowSolution(params: {
  challenge: string;
  nonce: string;
  ip: string;
  subnet: string;
}): boolean {
  const parts = params.challenge.split("|");
  if (parts.length !== 5 || !params.nonce || params.nonce.length > 32) {
    return false;
  }
  const [id, expStr, diffStr, challSubnet, sig] = parts;
  const exp = Number(expStr);
  const diff = Number(diffStr);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(exp) || exp < nowSec || diff < 12 || diff > 24) {
    return false;
  }
  if (challSubnet !== params.subnet) {
    return false;
  }
  const expectedSig = crypto
    .createHmac("sha256", env.security.appIntegritySecret)
    .update(`${id}|${expStr}|${diffStr}|${challSubnet}|${params.ip}`, "utf8")
    .digest("hex")
    .slice(0, 24);
  if (sig !== expectedSig) {
    return false;
  }
  if (usedPowCache.has(id)) {
    return false;
  }
  const digest = crypto
    .createHash("sha256")
    .update(`${params.challenge}:${params.nonce}`, "utf8")
    .digest();
  if (!hasLeadingZeroBits(digest, diff)) {
    return false;
  }
  usedPowCache.set(id, exp * 1000);
  return true;
}

export async function requireSignedAppClient(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  if (!env.security.requireAppSignature) {
    next();
    return;
  }

  const nowMs = Date.now();
  pruneCaches(nowMs);

  const ip = extractClientIp(req);
  const ts = String(req.headers["x-zenko-ts"] || "").trim();
  const nonce = String(req.headers["x-zenko-nonce"] || "").trim();
  const sig = String(req.headers["x-zenko-sig"] || "").trim().toLowerCase();
  const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<
    string,
    unknown
  >;
  const deviceId = String(req.headers["x-device-id"] || body.deviceId || "").trim();
  const cleanPath = req.originalUrl.split("?")[0];

  const tsNum = Number(ts);
  const nowSec = Math.floor(nowMs / 1000);
  const tsValid =
    Number.isFinite(tsNum) && Math.abs(nowSec - tsNum) <= 180;
  const nonceValid = nonce.length >= 12 && nonce.length <= 64 && !usedNonceCache.has(nonce);

  const expectedSig = computeClientRequestSignature({
    method: req.method,
    path: cleanPath,
    ts,
    nonce,
    deviceId,
  });

  const sigValid =
    sig.length === expectedSig.length &&
    crypto.timingSafeEqual(Buffer.from(sig, "utf8"), Buffer.from(expectedSig, "utf8"));

  if (!tsValid || !nonceValid || !sigValid || !deviceId) {
    const prev = sigStrikeCache.get(ip);
    const nextCount = prev && prev.resetAt > nowMs ? prev.count + 1 : 1;
    sigStrikeCache.set(ip, { count: nextCount, resetAt: nowMs + 15 * 60_000 });

    if (nextCount >= 3) {
      await banIpOrSubnet({
        target: ip,
        scope: "ip",
        reason: "Repeated invalid or unsigned automated script requests",
        count: nextCount,
      });
      if (mongoose.connection.readyState === 1) {
        await SecurityLogModel.create({
          event: "IP_AUTO_BANNED_BAD_SIGNATURE",
          ip,
          deviceId,
          detail: `3 invalid signature/script attempts on ${cleanPath}`,
        });
      }
    }

    res.status(403).json({
      success: false,
      code: 403,
      error: "App integrity check failed. Please use the official updated Zenko app.",
    });
    return;
  }

  usedNonceCache.set(nonce, nowMs + 200_000);
  next();
}

export async function blockBannedIps(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  if (
    req.path === "/health" ||
    req.path === "/gateway/webhook" ||
    req.path.startsWith("/telegram/webhook")
  ) {
    next();
    return;
  }

  const ip = extractClientIp(req);
  const subnet = extractIpSubnet(ip);
  const candidates = subnet && subnet !== ip ? [ip, subnet] : [ip];

  for (const candidate of candidates) {
    const cached = bannedIpCache.get(candidate);
    if (cached) {
      if (cached.expiresAt > Date.now()) {
        res.status(403).json({
          success: false,
          code: 403,
          error: "Your IP or network has been blocked due to suspicious automated activity.",
        });
        return;
      }
      bannedIpCache.delete(candidate);
    }
  }

  if (mongoose.connection.readyState === 1) {
    const dbBan = await BannedIpModel.findOne({ ip: { $in: candidates } }).lean<IBannedIp | null>();
    if (dbBan) {
      const exp = dbBan.expiresAt ? new Date(dbBan.expiresAt).getTime() : Date.now() + 86400000;
      if (exp > Date.now()) {
        bannedIpCache.set(dbBan.ip, { reason: dbBan.reason, expiresAt: exp });
        res.status(403).json({
          success: false,
          code: 403,
          error: "Your IP or network has been blocked due to suspicious automated activity.",
        });
        return;
      }
      await BannedIpModel.deleteOne({ ip: dbBan.ip });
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
  skip: (req) =>
    req.path === "/gateway/webhook" ||
    req.path === "/health" ||
    req.path.startsWith("/telegram/webhook"),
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

export const bankRateLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 15,
  keyGenerator: (req) => extractClientIp(req),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    code: 429,
    error: "Too many bank account changes. Please wait a few minutes.",
  },
});

export const pinRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  keyGenerator: (req) => extractClientIp(req),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    code: 429,
    error: "Too many PIN attempts. Please wait 15 minutes.",
  },
});

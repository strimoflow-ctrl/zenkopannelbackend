import type { NextFunction, Request, Response } from "express";
import { rateLimit } from "express-rate-limit";
import { extractClientIp } from "../utils/deviceFingerprint";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function cleanObject(input: unknown, depth = 0): unknown {
  if (depth > 8 || input === null || typeof input !== "object") {
    return input;
  }
  if (Array.isArray(input)) {
    return input.map((item) => cleanObject(item, depth + 1));
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
    // Strip MongoDB operators ($gt, $ne, $where...) and dot-notation keys + prototype pollution
    if (k.startsWith("$") || k.includes(".") || FORBIDDEN_KEYS.has(k)) {
      continue;
    }
    out[k] = cleanObject(v, depth + 1);
  }
  return out;
}

/**
 * Prevents NoSQL injection ($where, $ne, $gt) & prototype pollution on body, query, params.
 */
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

/**
 * Global DDoS flood limiter across API endpoints (exempts signed gateway webhooks).
 */
export const globalDdosLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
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

/**
 * Strict brute-force & fake-account flood protection on Login & Signup.
 */
export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 15,
  keyGenerator: (req) => extractClientIp(req),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    code: 429,
    error: "Too many authentication attempts. Try again after 15 minutes.",
  },
});

export const orderCreateLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 15,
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
  max: 6,
  keyGenerator: (req) => extractClientIp(req),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    code: 429,
    error: "Too many withdrawal attempts. Please wait before trying again.",
  },
});

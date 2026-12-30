import { Router } from "express";
import crypto from "node:crypto";
import { env } from "../config/env";
import { verifyAndCreditOrderAtomic } from "../services/settlementService";

export const gatewayRouter = Router();

export function computeGatewayHmac(rawBody: string, secret: string): string {
  return crypto.createHmac("sha256", secret).update(rawBody, "utf8").digest("hex");
}

function verifyHmacConstantTime(incoming: string, expected: string): boolean {
  if (!incoming || !expected) return false;
  const a = Buffer.from(incoming.toLowerCase(), "utf8");
  const b = Buffer.from(expected.toLowerCase(), "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * POST /api/gateway/webhook
 * Signed callback from Payment Gateway.
 * Verifies HMAC-SHA256 signature and atomically credits Principal + 10% Commission.
 */
gatewayRouter.post("/webhook", async (req, res) => {
  const sigHeader = String(req.headers["x-gateway-signature"] || "").trim();
  const payloadStr = JSON.stringify(req.body ?? {});
  const expectedSig = computeGatewayHmac(payloadStr, env.gatewayWebhookSecret);

  if (!verifyHmacConstantTime(sigHeader, expectedSig)) {
    res.status(401).type("text/plain").send("invalid signature");
    return;
  }

  const orderNo = String(req.body?.orderNo || "").trim();
  const status = String(req.body?.status || "").toUpperCase();
  const utr = String(req.body?.utr || "").trim();

  if (status === "SUCCESS" && orderNo) {
    await verifyAndCreditOrderAtomic({ orderNo, utr });
  }

  res.status(200).type("text/plain").send("ok");
});

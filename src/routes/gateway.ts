import { Router } from "express";
import crypto from "node:crypto";
import { env } from "../config/env";
import {
  isMerchantGatewayConfigured,
  verifyMerchantCallbackSign,
} from "../services/merchantGateway";
import {
  rejectOrderAtomic,
  verifyAndCreditOrderAtomic,
} from "../services/settlementService";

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

async function handleMerchantPayInNotify(data: Record<string, unknown>): Promise<void> {
  const orderNo = String(data.orderNo || "").trim();
  const orderState = String(data.orderState ?? "").trim();
  const businessNo = String(data.businessNo || "").trim();
  const rawPaid = data.realAmount ?? data.amount;
  const actualPaidAmount = rawPaid !== undefined ? Number(rawPaid) : undefined;
  const rawFee = data.totalFee;
  const gatewayFee = rawFee !== undefined ? Number(rawFee) : undefined;

  if (!orderNo) return;

  // orderState: 1 = Success, 2 = Failed, 4 = Closed
  if (orderState === "1") {
    await verifyAndCreditOrderAtomic({
      orderNo,
      utr: businessNo || undefined,
      actualPaidAmount:
        typeof actualPaidAmount === "number" && Number.isFinite(actualPaidAmount)
          ? actualPaidAmount
          : undefined,
      gatewayOrderId: businessNo || undefined,
      gatewayFee:
        typeof gatewayFee === "number" && Number.isFinite(gatewayFee)
          ? gatewayFee
          : undefined,
    });
  } else if (orderState === "2" || orderState === "4") {
    await rejectOrderAtomic({
      orderNo,
      reason: String(data.msg || "Payment failed or closed by gateway"),
      gatewayOrderId: businessNo || undefined,
    });
  }
}

/**
 * POST /api/gateway/payin-notify
 * Official Pay-In Async Notification URL to configure in Merchant Developer Console.
 * Verifies dynamic sorted MD5(data_without_sign + api_key), uses realAmount as truth,
 * atomically credits Principal + 10% Commission, and responds with plain string "ok".
 */
gatewayRouter.post("/payin-notify", async (req, res) => {
  const body = req.body as Record<string, unknown> | undefined;
  const data =
    body && typeof body.data === "object" && body.data !== null
      ? (body.data as Record<string, unknown>)
      : (body as Record<string, unknown> | undefined);

  if (!data || !isMerchantGatewayConfigured()) {
    res.status(401).type("text/plain").send("invalid signature");
    return;
  }

  if (data.merchNo && String(data.merchNo) !== env.gateway.merchNo) {
    res.status(401).type("text/plain").send("invalid merchant");
    return;
  }

  if (!verifyMerchantCallbackSign(data)) {
    res.status(401).type("text/plain").send("invalid signature");
    return;
  }

  await handleMerchantPayInNotify(data);
  res.status(200).type("text/plain").send("ok");
});

/**
 * POST /api/gateway/webhook
 * Supports both Merchant MD5 data callbacks AND HMAC-SHA256 gateway webhooks.
 */
gatewayRouter.post("/webhook", async (req, res) => {
  const body = req.body as Record<string, unknown> | undefined;
  const dataObj =
    body && typeof body.data === "object" && body.data !== null
      ? (body.data as Record<string, unknown>)
      : null;

  // If payload carries merchant MD5 `data.sign`, verify with Merchant API Key
  if (dataObj && typeof dataObj.sign === "string" && isMerchantGatewayConfigured()) {
    if (dataObj.merchNo && String(dataObj.merchNo) !== env.gateway.merchNo) {
      res.status(401).type("text/plain").send("invalid merchant");
      return;
    }
    if (!verifyMerchantCallbackSign(dataObj)) {
      res.status(401).type("text/plain").send("invalid signature");
      return;
    }
    await handleMerchantPayInNotify(dataObj);
    res.status(200).type("text/plain").send("ok");
    return;
  }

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

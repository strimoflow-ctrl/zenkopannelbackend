import crypto from "node:crypto";
import { env, round2 } from "../config/env";

export interface GatewayEnvelope<T = Record<string, unknown>> {
  code: number;
  msg?: string;
  data?: T;
}

export interface GatewayPayInCreateData {
  amount?: string;
  orderNo?: string;
  code_url?: string;
  merchNo?: string;
  sign?: string;
  currency?: string;
}

export interface GatewayPayInQueryData {
  amount?: string;
  realAmount?: string;
  totalFee?: string;
  businessNo?: string;
  orderNo?: string;
  merchNo?: string;
  orderState?: string | number;
  sign?: string;
}

export interface GatewayUtrCheckData {
  utr?: string;
  amount?: string;
  bind?: string | number;
  bindOrderNo?: string;
}

export function isMerchantGatewayConfigured(): boolean {
  return Boolean(
    env.gateway.apiUrl && env.gateway.merchNo && env.gateway.apiKey
  );
}

/**
 * Computes lowercase MD5(sorted non-empty key=value joined with '&' + api_key)
 * per Merchant API Docs Section 1.2 (excludes 'sign', null, undefined, and '').
 */
export function signMerchantParams(
  params: Record<string, unknown>,
  apiKey = env.gateway.apiKey
): string {
  const keys = Object.keys(params)
    .filter((k) => {
      if (k === "sign") return false;
      const v = params[k];
      return v !== undefined && v !== null && String(v) !== "";
    })
    .sort();

  const source = keys.map((k) => `${k}=${String(params[k])}`).join("&");
  return crypto
    .createHash("md5")
    .update(`${source}${apiKey}`, "utf8")
    .digest("hex")
    .toLowerCase();
}

export function verifyMerchantCallbackSign(
  data: Record<string, unknown> | undefined | null,
  apiKey = env.gateway.apiKey
): boolean {
  if (!data || typeof data !== "object") return false;
  const incoming = String(data.sign || "").trim().toLowerCase();
  if (!incoming || !apiKey) return false;
  const expected = signMerchantParams(data, apiKey);
  const a = Buffer.from(incoming, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

async function postGatewayJson<T>(
  endpointPath: string,
  unsignedBody: Record<string, unknown>,
  timeoutMs = 15000
): Promise<GatewayEnvelope<T>> {
  if (!isMerchantGatewayConfigured()) {
    throw new Error("Payment gateway credentials are not configured.");
  }
  const signedBody = {
    ...unsignedBody,
    sign: signMerchantParams(unsignedBody, env.gateway.apiKey),
  };

  const url = `${env.gateway.apiUrl}${endpointPath}`;
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify(signedBody),
    signal: AbortSignal.timeout(timeoutMs),
  });

  const text = await res.text();
  let parsed: GatewayEnvelope<T>;
  try {
    parsed = JSON.parse(text) as GatewayEnvelope<T>;
  } catch {
    throw new Error(`Gateway returned non-JSON response (${res.status}).`);
  }

  return parsed;
}

const NON_UPI_DOMAINS = new Set([
  "gmail.com",
  "yahoo.com",
  "hotmail.com",
  "outlook.com",
  "icloud.com",
  "example.com",
  "media",
  "keyframes",
  "import",
  "font-face",
  "charset",
  "supports",
  "layer",
  "w3.org",
]);

function decodeEscapedMarkup(raw: string): string {
  return raw
    .replace(/\\u0026/gi, "&")
    .replace(/\\u003d/gi, "=")
    .replace(/\\\//g, "/")
    .replace(/&amp;/gi, "&")
    .replace(/&#38;/g, "&")
    .replace(/&#x26;/gi, "&");
}

function normalizeToCanonicalUpiQr(
  rawDeepLink: string,
  orderNo: string,
  payAmount: number
): { upiId: string; qrData: string } | null {
  try {
    const cleaned = decodeEscapedMarkup(rawDeepLink).trim();
    const qIdx = cleaned.indexOf("?");
    if (qIdx === -1) return null;
    const sp = new URLSearchParams(cleaned.slice(qIdx + 1));
    const pa = (sp.get("pa") || "").trim();
    if (!pa || !pa.includes("@")) return null;

    // Deduplicate repeated keys (some cashiers emit pa=...&pa=...)
    sp.set("pa", pa);
    if (!sp.has("cu")) sp.set("cu", "INR");
    if (!sp.has("am")) sp.set("am", payAmount.toFixed(2));
    if (!sp.has("tn") && !sp.has("tr")) sp.set("tn", orderNo);
    return {
      upiId: pa,
      qrData: `upi://pay?${sp.toString()}`,
    };
  } catch {
    return null;
  }
}

function extractFirstValidUpi(text: string): string | null {
  const targetedPatterns = [
    /["'](?:upi|upiId|upi_id|vpa|payUpi|payeeVpa|merchantUpi)["']\s*[:=]\s*["']([a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9.-]{2,32})["']/i,
    /\bUPI\s*[:：]\s*([a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32})/i,
    /\bpa=([a-zA-Z0-9._-]+@[a-zA-Z0-9.-]{2,32})/i,
  ];
  for (const re of targetedPatterns) {
    const m = text.match(re);
    if (m && m[1]) {
      const candidate = decodeURIComponent(m[1]).trim();
      const domain = candidate.split("@")[1]?.toLowerCase() || "";
      if (!NON_UPI_DOMAINS.has(domain) && !domain.includes(".png") && !domain.includes(".jpg")) {
        return candidate;
      }
    }
  }

  const genericMatches = text.matchAll(
    /\b([a-zA-Z0-9._-]{3,50}@[a-zA-Z0-9]{2,24})\b/g
  );
  for (const match of genericMatches) {
    const candidate = match[1];
    const domain = candidate.split("@")[1]?.toLowerCase() || "";
    if (!NON_UPI_DOMAINS.has(domain) && !/^\d+$/.test(domain)) {
      return candidate;
    }
  }
  return null;
}

/**
 * Parses HTML/JSON content from a gateway cashier `code_url` page and extracts
 * the live UPI ID and canonical `upi://pay?...` QR string for the app.
 */
export function parseCashierPayload(
  rawBody: string,
  orderNo: string,
  payAmount: number
): { upiId: string; qrData: string } | null {
  const decoded = decodeEscapedMarkup(rawBody);

  // 1) Look for explicit UPI / Paytm / PhonePe / GPay intent URLs in cashier page
  const schemeMatch = decoded.match(
    /(?:upi:\/\/pay|paytmmp:\/\/pay|phonepe:\/\/pay|tez:\/\/upi\/pay)\?[^"'\s<>`]+/i
  );
  if (schemeMatch) {
    const parsed = normalizeToCanonicalUpiQr(schemeMatch[0], orderNo, payAmount);
    if (parsed) return parsed;
  }

  // 2) Try JSON extraction if cashier URL or XHR returned JSON
  try {
    const jsonObj = JSON.parse(rawBody) as Record<string, unknown>;
    const flat = JSON.stringify(jsonObj);
    const jsonScheme = decodeEscapedMarkup(flat).match(
      /(?:upi:\/\/pay|paytmmp:\/\/pay|phonepe:\/\/pay|tez:\/\/upi\/pay)\?[^"'\s<>`]+/i
    );
    if (jsonScheme) {
      const parsed = normalizeToCanonicalUpiQr(jsonScheme[0], orderNo, payAmount);
      if (parsed) return parsed;
    }
  } catch {
    // HTML response — continue to VPA extraction
  }

  // 3) Extract VPA / UPI ID from visible fields or script config & synthesize canonical UPI QR
  const upiId = extractFirstValidUpi(decoded);
  if (!upiId) return null;

  return {
    upiId,
    qrData: `upi://pay?pa=${encodeURIComponent(upiId)}&pn=${encodeURIComponent(
      env.gateway.fallbackUpiName || "ZenkoPay"
    )}&am=${payAmount.toFixed(2)}&cu=INR&tn=${encodeURIComponent(orderNo)}`,
  };
}

/**
 * Extracts `platOrderNum` & `mchId` from SPA cashier URLs like:
 * `https://cashier.example.com/newcashier/#/v9?orderNum=...&mchId=...`
 */
export function extractCashierSpaParams(
  codeUrl: string
): { origin: string; platOrderNum: string; mchId: string } | null {
  try {
    const u = new URL(codeUrl);
    const hashQuery = u.hash.includes("?") ? u.hash.split("?").slice(1).join("?") : "";
    const hashParams = new URLSearchParams(hashQuery);
    const platOrderNum =
      hashParams.get("orderNum") ||
      hashParams.get("order_num") ||
      u.searchParams.get("orderNum") ||
      u.searchParams.get("order_num") ||
      "";
    const mchId =
      hashParams.get("mchId") ||
      hashParams.get("mch_id") ||
      u.searchParams.get("mchId") ||
      u.searchParams.get("mch_id") ||
      "";

    if (platOrderNum && mchId) {
      return { origin: u.origin, platOrderNum, mchId };
    }
  } catch {
    // Ignore malformed URL
  }
  return null;
}

/**
 * Parses `/checkout/counter` JSON response (`data.upi`, `data.upiQrCode`, `data.paytmUrl`).
 */
export function parseCounterApiResponse(
  json: Record<string, unknown>,
  orderNo: string,
  payAmount: number
): { upiId: string; qrData: string } | null {
  const payload =
    json && typeof json.data === "object" && json.data !== null
      ? (json.data as Record<string, unknown>)
      : json;

  const rawQr = String(payload.upiQrCode || payload.paytmUrl || "").trim();
  const directUpi = String(payload.upi || payload.upiId || "").trim();

  if (rawQr) {
    const normalized = normalizeToCanonicalUpiQr(rawQr, orderNo, payAmount);
    if (normalized) {
      return {
        upiId: directUpi || normalized.upiId,
        qrData: normalized.qrData,
      };
    }
  }

  if (directUpi && directUpi.includes("@")) {
    return {
      upiId: directUpi,
      qrData: `upi://pay?pa=${encodeURIComponent(directUpi)}&pn=${encodeURIComponent(
        env.gateway.fallbackUpiName || "ZenkoPay"
      )}&am=${payAmount.toFixed(2)}&cu=INR&tn=${encodeURIComponent(orderNo)}`,
    };
  }
  return null;
}

export async function extractCashierPaymentDetails(
  codeUrl: string,
  orderNo: string,
  payAmount: number
): Promise<{ upiId: string; qrData: string }> {
  // 1) Fast path for Vue/SPA cashiers (e.g. `#/v9?orderNum=...&mchId=...`) via `/checkout/counter`
  const spaParams = extractCashierSpaParams(codeUrl);
  if (spaParams) {
    try {
      const counterRes = await fetch(`${spaParams.origin}/checkout/counter`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          Origin: spaParams.origin,
          Referer: `${spaParams.origin}/newcashier/`,
          "User-Agent":
            "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36",
          "X-Request-ID": `${Date.now()}-zk${Math.random().toString(36).slice(2, 8)}`,
          "X-Request-Timestamp": new Date().toISOString(),
        },
        body: JSON.stringify({
          platOrderNum: spaParams.platOrderNum,
          mchId: spaParams.mchId,
        }),
        signal: AbortSignal.timeout(12000),
      });

      if (counterRes.ok) {
        const counterJson = (await counterRes.json()) as Record<string, unknown>;
        const counterParsed = parseCounterApiResponse(counterJson, orderNo, payAmount);
        if (counterParsed) return counterParsed;
      }
    } catch {
      // Fall through to generic HTML/API extraction
    }
  }

  // 2) Generic HTML / JSON fallback
  const res = await fetch(codeUrl, {
    method: "GET",
    headers: {
      "User-Agent":
        "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36",
      Accept: "text/html,application/json,*/*",
    },
    redirect: "follow",
    signal: AbortSignal.timeout(12000),
  });

  if (!res.ok) {
    throw new Error(`Cashier page unreachable (${res.status}).`);
  }

  const body = await res.text();
  const parsed = parseCashierPayload(body, orderNo, payAmount);
  if (parsed) return parsed;

  // Check if cashier HTML embeds a same-origin API detail path (for SPA cashiers)
  const codeOrigin = new URL(res.url || codeUrl).origin;
  const apiPathMatch = body.match(
    /["'](\/api\/[^"'\s]+(?:info|detail|order|pay|cashier)[^"'\s]*)["']/i
  );
  if (apiPathMatch?.[1]) {
    try {
      const subRes = await fetch(`${codeOrigin}${apiPathMatch[1]}`, {
        headers: { Accept: "application/json,text/plain,*/*" },
        signal: AbortSignal.timeout(8000),
      });
      if (subRes.ok) {
        const subText = await subRes.text();
        const subParsed = parseCashierPayload(subText, orderNo, payAmount);
        if (subParsed) return subParsed;
      }
    } catch {
      // Fall through to error
    }
  }

  throw new Error("Could not extract UPI/QR details from gateway cashier page.");
}

export async function createGatewayPayInOrder(params: {
  orderNo: string;
  payAmount: number;
  notifyUrl?: string;
}): Promise<{
  codeUrl: string;
  upiId: string;
  qrData: string;
}> {
  const notifyUrl =
    params.notifyUrl || `${env.appPublicUrl}/api/gateway/payin-notify`;

  const envelope = await postGatewayJson<GatewayPayInCreateData>("/api/payIn", {
    merchNo: env.gateway.merchNo,
    orderNo: params.orderNo,
    amount: round2(params.payAmount).toFixed(2),
    currency: "INR",
    notifyUrl,
  });

  if (envelope.code !== 0 || !envelope.data?.code_url) {
    throw new Error(envelope.msg || "Gateway failed to create Pay-In order.");
  }

  const codeUrl = String(envelope.data.code_url).trim();
  const extracted = await extractCashierPaymentDetails(
    codeUrl,
    params.orderNo,
    round2(params.payAmount)
  );

  return {
    codeUrl,
    upiId: extracted.upiId,
    qrData: extracted.qrData,
  };
}

export async function checkGatewayUtr(utr: string): Promise<{
  ok: boolean;
  bound: boolean;
  bindOrderNo?: string;
  amount?: number;
}> {
  const envelope = await postGatewayJson<GatewayUtrCheckData>("/api/utr/check", {
    merchNo: env.gateway.merchNo,
    utr,
  });

  if (envelope.code !== 0 || !envelope.data) {
    return { ok: false, bound: false };
  }

  const bound = String(envelope.data.bind || "0") === "1";
  const amountNum = envelope.data.amount ? Number(envelope.data.amount) : undefined;
  return {
    ok: true,
    bound,
    bindOrderNo: envelope.data.bindOrderNo
      ? String(envelope.data.bindOrderNo)
      : undefined,
    amount: Number.isFinite(amountNum) ? amountNum : undefined,
  };
}

export async function submitGatewayUtr(params: {
  orderNo: string;
  utr: string;
}): Promise<{ ok: boolean; msg: string }> {
  // Section 2.8 Submit UTR (Custom Cashier)
  const chargeRes = await postGatewayJson("/api/payIn/chargeUtr", {
    merchNo: env.gateway.merchNo,
    orderNo: params.orderNo,
    utr: params.utr,
  });
  if (chargeRes.code === 0) {
    return { ok: true, msg: chargeRes.msg || "success" };
  }

  // Fallback to Section 2.7 Pay-In Supplement (/api/payIn/bind) if needed
  const bindRes = await postGatewayJson("/api/payIn/bind", {
    merchNo: env.gateway.merchNo,
    orderNo: params.orderNo,
    utr: params.utr,
  });
  return {
    ok: bindRes.code === 0,
    msg: bindRes.msg || chargeRes.msg || "UTR submit failed",
  };
}

export async function queryGatewayPayIn(orderNo: string): Promise<{
  orderState: string;
  amount?: number;
  businessNo?: string;
  totalFee?: number;
  verifiedSign: boolean;
}> {
  const envelope = await postGatewayJson<GatewayPayInQueryData>(
    "/api/payIn/query",
    {
      merchNo: env.gateway.merchNo,
      orderNo,
    }
  );

  if (envelope.code !== 0 || !envelope.data) {
    throw new Error(envelope.msg || "Gateway Pay-In query failed.");
  }

  const dataRecord = envelope.data as unknown as Record<string, unknown>;
  const verifiedSign = verifyMerchantCallbackSign(dataRecord);
  const rawAmt = envelope.data.realAmount ?? envelope.data.amount;
  const parsedAmt = rawAmt !== undefined ? Number(rawAmt) : undefined;
  const parsedFee =
    envelope.data.totalFee !== undefined ? Number(envelope.data.totalFee) : undefined;

  return {
    orderState: String(envelope.data.orderState ?? "0"),
    amount: Number.isFinite(parsedAmt) ? parsedAmt : undefined,
    businessNo: envelope.data.businessNo
      ? String(envelope.data.businessNo).trim()
      : undefined,
    totalFee: Number.isFinite(parsedFee) ? parsedFee : undefined,
    verifiedSign,
  };
}

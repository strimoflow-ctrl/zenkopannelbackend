import crypto from "node:crypto";
import { env } from "../config/env";

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

function getSigningKey(secretKey: string, dateStamp: string, region: string, service: string): Buffer {
  const kDate = hmacSha256(`AWS4${secretKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  return hmacSha256(kService, "aws4_request");
}

function encodeR2Key(key: string): string {
  return key
    .replace(/^\/+/, "")
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

export function isR2Configured(): boolean {
  return Boolean(
    env.r2.accessKeyId &&
      env.r2.secretAccessKey &&
      env.r2.endpoint &&
      env.r2.bucketName
  );
}

export function signR2Request(params: {
  method: "GET" | "PUT" | "DELETE";
  key: string;
  body?: Buffer;
  contentType?: string;
  now?: Date;
}): { url: string; headers: Record<string, string> } {
  const endpointUrl = new URL(env.r2.endpoint);
  const bucket = env.r2.bucketName;
  const encodedKey = encodeR2Key(params.key);
  const canonicalUri = `/${bucket}/${encodedKey}`;
  const fullUrl = `${endpointUrl.origin}${canonicalUri}`;

  const now = params.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(params.body ?? "");

  const headersToSign: Record<string, string> = {
    host: endpointUrl.host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
  };
  if (params.contentType) {
    headersToSign["content-type"] = params.contentType;
  }

  const sortedHeaderKeys = Object.keys(headersToSign).sort();
  const canonicalHeaders = sortedHeaderKeys
    .map((k) => `${k}:${headersToSign[k]}\n`)
    .join("");
  const signedHeaders = sortedHeaderKeys.join(";");

  const canonicalRequest = [
    params.method,
    canonicalUri,
    "", // canonical querystring
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/auto/s3/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const signingKey = getSigningKey(env.r2.secretAccessKey, dateStamp, "auto", "s3");
  const signature = crypto
    .createHmac("sha256", signingKey)
    .update(stringToSign, "utf8")
    .digest("hex");

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${env.r2.accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return {
    url: fullUrl,
    headers: {
      ...headersToSign,
      Authorization: authorization,
    },
  };
}

export async function uploadBufferToR2(params: {
  key: string;
  body: Buffer;
  contentType: string;
}): Promise<void> {
  if (!isR2Configured()) {
    throw new Error("Cloudflare R2 storage is not configured.");
  }
  const signed = signR2Request({
    method: "PUT",
    key: params.key,
    body: params.body,
    contentType: params.contentType,
  });

  const res = await fetch(signed.url, {
    method: "PUT",
    headers: {
      ...signed.headers,
      "Content-Length": String(params.body.byteLength),
    },
    body: new Uint8Array(params.body),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`R2 upload failed (${res.status}): ${errText.slice(0, 120)}`);
  }
}

export async function getObjectFromR2(key: string): Promise<{
  buffer: Buffer;
  contentType: string;
}> {
  if (!isR2Configured()) {
    throw new Error("Cloudflare R2 storage is not configured.");
  }
  const signed = signR2Request({ method: "GET", key });
  const res = await fetch(signed.url, {
    method: "GET",
    headers: signed.headers,
  });
  if (!res.ok) {
    throw new Error(`R2 fetch failed (${res.status})`);
  }
  const arr = await res.arrayBuffer();
  return {
    buffer: Buffer.from(arr),
    contentType: res.headers.get("content-type") || "image/jpeg",
  };
}

export async function deleteObjectFromR2(key: string): Promise<void> {
  if (!isR2Configured()) return;
  const signed = signR2Request({ method: "DELETE", key });
  await fetch(signed.url, {
    method: "DELETE",
    headers: signed.headers,
  }).catch(() => {});
}

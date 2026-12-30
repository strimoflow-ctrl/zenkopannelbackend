import crypto from "node:crypto";
import type { Request } from "express";

export interface ClientDeviceTelemetry {
  clientIp: string;
  ipSubnet: string;
  hasProxyChain: boolean;
  userAgent: string;
  deviceId: string;
  deviceModel: string;
  deviceManufacturer: string;
  osVersion: string;
  appVersion: string;
  deviceFingerprint: string;
}

export function extractIpSubnet(ip: string): string {
  const clean = ip.replace(/^::ffff:/, "").trim();
  const ipv4Parts = clean.split(".");
  if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^\d{1,3}$/.test(p))) {
    return `${ipv4Parts[0]}.${ipv4Parts[1]}.${ipv4Parts[2]}.0/24`;
  }
  if (clean.includes(":")) {
    const groups = clean.split(":").filter(Boolean);
    if (groups.length >= 4) {
      return `${groups.slice(0, 4).join(":")}::/64`;
    }
  }
  return clean || "unknown";
}

export function extractClientIp(req: Request): string {
  const cfIp = req.headers["cf-connecting-ip"];
  if (typeof cfIp === "string" && cfIp.trim()) {
    return cfIp.trim().replace(/^::ffff:/, "");
  }
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) {
    return xff.split(",")[0].trim().replace(/^::ffff:/, "");
  }
  return (req.ip || req.socket.remoteAddress || "unknown").replace(/^::ffff:/, "");
}

/**
 * Extracts zero-permission device telemetry from headers or request body.
 * On Android/Flutter, deviceId (Android SSAID / app-scoped UUID), model, brand,
 * and OS version require ZERO runtime permissions.
 */
export function extractDeviceTelemetry(req: Request): ClientDeviceTelemetry {
  const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<
    string,
    unknown
  >;

  const rawDeviceId = String(
    req.headers["x-device-id"] || body.deviceId || ""
  )
    .trim()
    .slice(0, 128);

  const deviceModel = String(
    req.headers["x-device-model"] || body.deviceModel || "Unknown Device"
  )
    .trim()
    .slice(0, 80);

  const deviceManufacturer = String(
    req.headers["x-device-brand"] || body.deviceManufacturer || "Unknown"
  )
    .trim()
    .slice(0, 60);

  const osVersion = String(
    req.headers["x-os-version"] || body.osVersion || "Android"
  )
    .trim()
    .slice(0, 40);

  const appVersion = String(
    req.headers["x-app-version"] || body.appVersion || "1.0.0"
  )
    .trim()
    .slice(0, 30);

  const clientIp = extractClientIp(req);
  const ipSubnet = extractIpSubnet(clientIp);
  const xffHeader = String(req.headers["x-forwarded-for"] || "");
  const hasProxyChain =
    (xffHeader.includes(",") && xffHeader.split(",").length > 2) ||
    Boolean(req.headers["via"]);
  const userAgent = String(req.headers["user-agent"] || "").slice(0, 256);

  // Server-computed deterministic SHA-256 fingerprint
  const fingerprintRaw = [
    rawDeviceId || "no-device-id",
    deviceManufacturer.toLowerCase(),
    deviceModel.toLowerCase(),
    osVersion.toLowerCase(),
  ].join("|");

  const deviceFingerprint = crypto
    .createHash("sha256")
    .update(fingerprintRaw, "utf8")
    .digest("hex");

  return {
    clientIp,
    ipSubnet,
    hasProxyChain,
    userAgent,
    deviceId: rawDeviceId,
    deviceModel,
    deviceManufacturer,
    osVersion,
    appVersion,
    deviceFingerprint,
  };
}

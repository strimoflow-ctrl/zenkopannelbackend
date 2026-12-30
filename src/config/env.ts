import dotenv from "dotenv";

dotenv.config({ quiet: true });

export const env = {
  port: Number(process.env.PORT || 5000),
  nodeEnv: process.env.NODE_ENV || "development",
  isProd: process.env.NODE_ENV === "production",
  appPublicUrl: (process.env.APP_PUBLIC_URL || "http://localhost:5000").replace(/\/+$/, ""),
  allowedOrigins: (process.env.ALLOWED_ORIGINS || "http://localhost:3000,http://localhost:5000")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean),

  mongodbUri:
    process.env.MONGODB_URI ||
    (process.env.NODE_ENV === "production" ? "" : "mongodb://127.0.0.1:27017/zenko_db"),
  jwtSecret:
    process.env.JWT_SECRET ||
    (process.env.NODE_ENV === "production" ? "" : "zenko-dev-jwt-secret-replace-in-prod"),
  gatewayWebhookSecret:
    process.env.GATEWAY_WEBHOOK_SECRET ||
    (process.env.NODE_ENV === "production" ? "" : "zenko-dev-webhook-secret"),

  security: {
    maxAccountsPerDevice: Math.max(1, Number(process.env.MAX_ACCOUNTS_PER_DEVICE || 1)),
    maxSignupsPerIp24h: Math.max(1, Number(process.env.MAX_SIGNUPS_PER_IP_24H || 2)),
    enforceStrictDeviceBinding: process.env.ENFORCE_STRICT_DEVICE_BINDING !== "false",
  },

  rates: {
    fixedCommissionPercent: Number(process.env.FIXED_COMMISSION_PERCENT ?? 10),
    l1ReferralPercent: Number(process.env.L1_REFERRAL_PERCENT ?? 2),
    l2ReferralPercent: Number(process.env.L2_REFERRAL_PERCENT ?? 1),
    l3ReferralPercent: Number(process.env.L3_REFERRAL_PERCENT ?? 0.5),
  },

  gateway: {
    apiUrl: (process.env.GATEWAY_API_URL || "").replace(/\/+$/, ""),
    merchNo: process.env.GATEWAY_MERCH_NO || "",
    apiKey: process.env.GATEWAY_API_KEY || "",
    fallbackUpiId: process.env.FALLBACK_UPI_ID || "zenkogateway@ybl",
    fallbackUpiName: process.env.FALLBACK_UPI_NAME || "ZenkoGateway",
    usdtAddress: process.env.USDT_DEPOSIT_ADDRESS || "TX8fK9mN2qP5rV1wZ9cL4pQ8xR7sT2uV3wX",
    usdtNetwork: process.env.USDT_NETWORK || "TRC20",
    minOrderInr: Number(process.env.MIN_ORDER_INR ?? 100),
    maxOrderInr: Number(process.env.MAX_ORDER_INR ?? 100000),
    minWithdrawInr: Number(process.env.MIN_WITHDRAW_INR ?? 100),
    maxWithdrawInr: Number(process.env.MAX_WITHDRAW_INR ?? 50000),
  },
};

export function round2(n: number): number {
  return Math.round((n + Number.EPSILON) * 100) / 100;
}

import dotenv from "dotenv";

dotenv.config({ quiet: true });

export const env = {
  port: Number(process.env.PORT || 5000),
  nodeEnv: process.env.NODE_ENV || "development",
  isProd: process.env.NODE_ENV === "production",
  appPublicUrl: (process.env.APP_PUBLIC_URL || "http://localhost:5000").replace(/\/+$/, ""),
  keepAlive: {
    enabled: process.env.KEEP_ALIVE_ENABLED !== "false",
    intervalMinutes: Math.max(
      1,
      Math.min(14, Number(process.env.KEEP_ALIVE_INTERVAL_MINUTES || 10))
    ),
    targetUrl: (process.env.KEEP_ALIVE_URL || "").trim(),
  },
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
    spamBurstWindowMinutes: Math.max(1, Number(process.env.SPAM_BURST_WINDOW_MINUTES || 10)),
    maxSignupsPerIpBurst: Math.max(2, Number(process.env.MAX_SIGNUPS_PER_IP_BURST || 4)),
    maxSignupsPerIp24h: Math.max(3, Number(process.env.MAX_SIGNUPS_PER_IP_24H || 10)),
    maxSignupsPerSubnetBurst: Math.max(3, Number(process.env.MAX_SIGNUPS_PER_SUBNET_BURST || 6)),
    maxSignupsPerDeviceBurst: Math.max(2, Number(process.env.MAX_SIGNUPS_PER_DEVICE_BURST || 4)),
    globalSignupsPerMinute: Math.max(5, Number(process.env.GLOBAL_SIGNUPS_PER_MINUTE_LIMIT || 15)),
    ipBanHours: Math.max(1, Number(process.env.IP_BAN_HOURS || 24)),
    requireAppSignature: process.env.REQUIRE_APP_SIGNATURE !== "false",
    appIntegritySecret: process.env.APP_INTEGRITY_SECRET || "zenko-client-shield-v2-2026",
    powDifficultyBits: Math.min(22, Math.max(12, Number(process.env.POW_DIFFICULTY_BITS || 16))),
  },

  rates: {
    fixedCommissionPercent: Number(process.env.FIXED_COMMISSION_PERCENT ?? 6),
  },

  gateway: {
    apiUrl: (process.env.GATEWAY_API_URL || "").replace(/\/+$/, ""),
    merchNo: process.env.GATEWAY_MERCH_NO || "",
    apiKey: process.env.GATEWAY_API_KEY || "",
    fallbackUpiId: process.env.FALLBACK_UPI_ID || "zenkogateway@ybl",
    fallbackUpiName: process.env.FALLBACK_UPI_NAME || "ZenkoGateway",
    usdtEnabled: process.env.USDT_ENABLED === "true",
    usdtAddress: process.env.USDT_DEPOSIT_ADDRESS || "",
    usdtNetwork: process.env.USDT_NETWORK || "TRC20",
    minOrderInr: Number(process.env.MIN_ORDER_INR ?? 300),
    maxOrderInr: Number(process.env.MAX_ORDER_INR ?? 100000),
    minWithdrawInr: Number(process.env.MIN_WITHDRAW_INR ?? 100),
    maxWithdrawInr: Number(process.env.MAX_WITHDRAW_INR ?? 50000),
    minWithdrawCommissionInr: Number(process.env.MIN_WITHDRAW_COMMISSION_INR ?? 200),
    maxPendingOrders: Math.max(1, Number(process.env.MAX_PENDING_ORDERS || 5)),
    maxPendingWithdrawals: Math.max(1, Number(process.env.MAX_PENDING_WITHDRAWALS || 3)),
    maxBanksPerUser: Math.max(1, Number(process.env.MAX_BANKS_PER_USER || 5)),
    orderExpireMinutes: Math.max(5, Number(process.env.ORDER_EXPIRE_MINUTES || 30)),
    requireWithdrawPin: process.env.REQUIRE_WITHDRAW_PIN !== "false",
  },

  telegram: {
    botToken: (process.env.TG_BOT_TOKEN || "").trim(),
    webhookSecret: (
      process.env.TG_WEBHOOK_SECRET ||
      process.env.GATEWAY_WEBHOOK_SECRET ||
      "zenko-tg-webhook-secret"
    ).trim(),
    useWebhook:
      process.env.TG_USE_WEBHOOK === "true" ||
      (process.env.NODE_ENV === "production" && Boolean(process.env.APP_PUBLIC_URL)),
    adminIds: (process.env.TG_ADMIN_IDS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    audioFileId: (process.env.TG_AUDIO_FILE_ID || "").trim(),
    audioType: ((process.env.TG_AUDIO_TYPE || "audio").trim().toLowerCase() === "voice"
      ? "voice"
      : "audio") as "audio" | "voice",
    apkFileId: (process.env.TG_APK_FILE_ID || "").trim(),
    autoSendApkOnStart: process.env.TG_AUTO_SEND_APK_ON_START === "true",
    channelUrl: (process.env.TG_CHANNEL_URL || "https://t.me/+yhvyTu5z22w5YmM1").trim(),
    proofsUrl: (process.env.TG_PROOFS_URL || "https://t.me/+yhvyTu5z22w5YmM1").trim(),
    proofsChatId: (process.env.TG_PROOFS_CHAT_ID || "-1005871450768").trim(),
    botUsername: (process.env.TG_BOT_USERNAME || "zenkopannelbot").trim().replace(/^@/, ""),
    supportChatUrl: (process.env.TG_SUPPORT_CHAT_URL || "https://t.me/Zenkoboss").trim(),
    analyticsFlushMinutes: Math.max(
      1,
      Number(process.env.TG_ANALYTICS_FLUSH_MINUTES || 20)
    ),
    spamBlockHours: Math.max(1, Number(process.env.TG_SPAM_BLOCK_HOURS || 24)),
    channelMinGapSeconds: Math.max(
      3,
      Number(process.env.TG_CHANNEL_MIN_GAP_SECONDS || 10)
    ),
    channelMaxPerHour: Math.max(
      5,
      Number(process.env.TG_CHANNEL_MAX_PER_HOUR || 30)
    ),
  },

  r2: {
    accessKeyId: (process.env.CLOUDFLARE_R2_ACCESS_KEY_ID || "").trim(),
    secretAccessKey: (process.env.CLOUDFLARE_R2_SECRET_ACCESS_KEY || "").trim(),
    endpoint: (process.env.CLOUDFLARE_R2_ENDPOINT || "")
      .trim()
      .replace(/\/+$/, ""),
    bucketName: (process.env.CLOUDFLARE_R2_BUCKET_NAME || "zenko")
      .trim()
      .replace(/^\/+|\/+$/g, ""),
    keyPrefix: (process.env.CLOUDFLARE_R2_KEY_PREFIX || "proofs")
      .trim()
      .replace(/^\/+|\/+$/g, ""),
  },
};

export function round2(n: number): number {
  return Math.round((n + Number.EPSILON) * 100) / 100;
}

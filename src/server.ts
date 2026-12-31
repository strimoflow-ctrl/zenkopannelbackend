import express from "express";
import helmet from "helmet";
import cors from "cors";
import compression from "compression";
import mongoose from "mongoose";
import dns from "node:dns";
import { env } from "./config/env";
import { getCacheStats } from "./utils/cache";
import {
  blockBannedIps,
  globalDdosLimiter,
  sanitizeNoSqlInput,
} from "./middleware/security";
import { authRouter } from "./routes/auth";
import { userRouter } from "./routes/user";
import { bankRouter } from "./routes/bank";
import { ordersRouter } from "./routes/orders";
import { withdrawalsRouter } from "./routes/withdrawals";
import { gatewayRouter } from "./routes/gateway";
import { telegramRouter } from "./routes/telegram";
import { startTelegramBot, stopTelegramBot } from "./bot/telegramBot";
import {
  startOrderExpiryScheduler,
  stopOrderExpiryScheduler,
} from "./services/settlementService";
import { UserModel } from "./models/User";
import { BotConfigModel } from "./models/BotConfig";
import { BannedIpModel } from "./models/BannedIp";
import { BankAccountModel } from "./models/BankAccount";
import { OrderModel } from "./models/Order";
import { WithdrawalModel } from "./models/Withdrawal";
import { LedgerModel, SecurityLogModel } from "./models/Ledger";
import {
  TelegramBotDailyStatModel,
  TelegramBotUserModel,
} from "./models/TelegramAnalytics";

let keepAliveTimer: NodeJS.Timeout | null = null;

function buildHealthPayload() {
  return {
    success: true,
    service: "Zenko Secure REST API",
    mongoConnected: mongoose.connection.readyState === 1,
    dbName: mongoose.connection.name || "zenko_db",
    fixedCommissionPercent: env.rates.fixedCommissionPercent,
    cache: getCacheStats(),
    timestamp: new Date().toISOString(),
  };
}

export function startKeepAliveScheduler(): void {
  if (!env.keepAlive.enabled || keepAliveTimer) return;
  const rawTarget =
    env.keepAlive.targetUrl ||
    (env.appPublicUrl && !env.appPublicUrl.includes("localhost") && !env.appPublicUrl.includes("127.0.0.1")
      ? `${env.appPublicUrl}/health`
      : "");
  if (!rawTarget) return;

  const intervalMs = env.keepAlive.intervalMinutes * 60_000;
  keepAliveTimer = setInterval(() => {
    void fetch(rawTarget, {
      method: "HEAD",
      signal: AbortSignal.timeout(8000),
    }).catch(() => {});
  }, intervalMs);
  keepAliveTimer.unref();
  console.log(
    `[Zenko KeepAlive] Self-HEAD active every ${env.keepAlive.intervalMinutes}m -> ${rawTarget}`
  );
}

export function stopKeepAliveScheduler(): void {
  if (keepAliveTimer) {
    clearInterval(keepAliveTimer);
    keepAliveTimer = null;
  }
}

export function createApp(): express.Express {
  const app = express();
  app.set("trust proxy", 1);
  app.disable("x-powered-by");

  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: "cross-origin" },
    })
  );
  app.use(compression());
  app.use(
    cors({
      origin: (origin, cb) => {
        if (!origin || env.allowedOrigins.includes(origin)) {
          cb(null, true);
        } else {
          cb(new Error("CORS origin blocked"));
        }
      },
      credentials: true,
    })
  );

  app.use(express.json({ limit: "512kb" }));
  app.use(express.urlencoded({ extended: true, limit: "512kb" }));
  app.use(sanitizeNoSqlInput);

  // Ultra-lightweight HEAD & GET health endpoints (before rate-limiters for external monitors & keep-alive)
  app.head("/health", (_req, res) => {
    res.status(200).end();
  });
  app.get("/health", (_req, res) => {
    res.json(buildHealthPayload());
  });
  app.head("/api/health", (_req, res) => {
    res.status(200).end();
  });
  app.get("/api/health", (_req, res) => {
    res.json(buildHealthPayload());
  });

  // Payment screenshots are NEVER exposed publicly; only served via authenticated /api/orders/:id/proof-image
  app.use("/api", blockBannedIps, globalDdosLimiter);

  app.use("/api/auth", authRouter);
  app.use("/api/user", userRouter);
  app.use("/api/bank", bankRouter);
  app.use("/api/orders", ordersRouter);
  app.use("/api/withdrawals", withdrawalsRouter);
  app.use("/api/gateway", gatewayRouter);
  app.use("/api/telegram", telegramRouter);

  app.use(
    (
      err: Error,
      _req: express.Request,
      res: express.Response,
      _next: express.NextFunction
    ) => {
      res.status(400).json({
        success: false,
        code: 400,
        error: err.message || "Bad request",
      });
    }
  );

  return app;
}

export async function connectAndSyncDatabase(): Promise<void> {
  if (!env.mongodbUri || !env.jwtSecret) {
    throw new Error(
      "Missing MONGODB_URI or JWT_SECRET in environment variables (.env)."
    );
  }
  const mongoOpts = {
    maxPoolSize: 50,
    minPoolSize: 5,
    serverSelectionTimeoutMS: 8000,
    socketTimeoutMS: 30000,
  };
  try {
    await mongoose.connect(env.mongodbUri, mongoOpts);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes("querySrv") || msg.includes("ECONNREFUSED")) {
      dns.setServers(["8.8.8.8", "1.1.1.1"]);
      await mongoose.connect(env.mongodbUri, mongoOpts);
    } else {
      throw err;
    }
  }

  await Promise.all([
    UserModel.syncIndexes(),
    BotConfigModel.syncIndexes(),
    BannedIpModel.syncIndexes(),
    BankAccountModel.syncIndexes(),
    OrderModel.syncIndexes(),
    WithdrawalModel.syncIndexes(),
    LedgerModel.syncIndexes(),
    SecurityLogModel.syncIndexes(),
    TelegramBotUserModel.syncIndexes(),
    TelegramBotDailyStatModel.syncIndexes(),
  ]);
}

async function startServer() {
  await connectAndSyncDatabase();
  console.log(`[Zenko Backend] Connected to MongoDB (${mongoose.connection.name}) & synced indexes.`);

  const app = createApp();
  const server = app.listen(env.port, () => {
    console.log(`[Zenko Backend] Listening on port ${env.port} (${env.nodeEnv})`);
    startKeepAliveScheduler();
    startOrderExpiryScheduler();
    void startTelegramBot().catch((err) => {
      console.error("[Zenko TelegramBot] Startup error:", err);
    });
  });

  const shutdown = async () => {
    console.log("[Zenko Backend] Graceful shutdown...");
    stopKeepAliveScheduler();
    stopOrderExpiryScheduler();
    await stopTelegramBot();
    server.close(async () => {
      await mongoose.disconnect();
      process.exit(0);
    });
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

if (require.main === module) {
  startServer().catch((err) => {
    console.error("[Zenko Backend] Startup failed:", err);
    process.exit(1);
  });
}

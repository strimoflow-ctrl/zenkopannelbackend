import { Router } from "express";
import { env } from "../config/env";
import { handleTelegramUpdate, type TelegramUpdate } from "../bot/telegramBot";

export const telegramRouter = Router();

telegramRouter.post("/webhook/:secret", (req, res) => {
  const paramSecret = String(req.params.secret || "");
  const headerSecret = String(req.headers["x-telegram-bot-api-secret-token"] || "");

  if (
    !env.telegram.webhookSecret ||
    paramSecret !== env.telegram.webhookSecret ||
    (headerSecret && headerSecret !== env.telegram.webhookSecret)
  ) {
    res.status(401).json({ success: false, code: 401, error: "Unauthorized webhook" });
    return;
  }

  res.status(200).send("ok");
  const update = (req.body || {}) as TelegramUpdate;
  void handleTelegramUpdate(update);
});

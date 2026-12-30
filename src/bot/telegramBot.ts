import mongoose from "mongoose";
import { env } from "../config/env";
import { BotConfigModel, type IBotConfig } from "../models/BotConfig";

export interface TelegramInlineButton {
  text: string;
  callback_data?: string;
  url?: string;
}

export interface TelegramUpdate {
  update_id?: number;
  message?: {
    message_id?: number;
    from?: { id: number; username?: string; first_name?: string };
    chat: { id: number; type?: string };
    text?: string;
    audio?: { file_id: string; file_name?: string; mime_type?: string };
    voice?: { file_id: string; mime_type?: string };
    document?: { file_id: string; file_name?: string; mime_type?: string };
  };
  callback_query?: {
    id: string;
    from: { id: number; username?: string };
    message?: { chat: { id: number }; message_id: number };
    data?: string;
  };
}

interface CachedMedia {
  audioFileId: string;
  audioType: "audio" | "voice";
  apkFileId: string;
  apkFileName: string;
}

const mediaCache: CachedMedia = {
  audioFileId: env.telegram.audioFileId,
  audioType: env.telegram.audioType,
  apkFileId: env.telegram.apkFileId,
  apkFileName: "Zenko.apk",
};

let pollingActive = false;
let pollingAbort: AbortController | null = null;

export function buildStartInlineKeyboard(): TelegramInlineButton[][] {
  return [
    [
      { text: "📲 Download App", callback_data: "zenko:download_apk" },
      { text: "💬 Chats", url: env.telegram.supportChatUrl },
    ],
    [
      { text: "✅ Proofs", url: env.telegram.proofsUrl },
      { text: "📢 Official Channel", url: env.telegram.channelUrl },
    ],
  ];
}

export function buildApkCaption(): string {
  return [
    "📲 Download this Official Zenko App",
    "",
    "✅ 100% Official & Verified Build",
    `💰 Earn Fixed ${env.rates.fixedCommissionPercent}% Commission on Every Order`,
    "",
    `📢 Proofs & Official Channel: ${env.telegram.channelUrl}`,
    `💬 Support Chat: @Zenkoboss (${env.telegram.supportChatUrl})`,
  ].join("\n");
}

export async function syncBotMediaFromDb(): Promise<CachedMedia> {
  if (mongoose.connection.readyState === 1) {
    const doc = await BotConfigModel.findOne({ key: "zenko_main" }).lean<IBotConfig | null>();
    if (doc) {
      if (!env.telegram.audioFileId && doc.audioFileId) {
        mediaCache.audioFileId = doc.audioFileId;
        mediaCache.audioType = doc.audioType === "voice" ? "voice" : "audio";
      }
      if (!env.telegram.apkFileId && doc.apkFileId) {
        mediaCache.apkFileId = doc.apkFileId;
        mediaCache.apkFileName = doc.apkFileName || "Zenko.apk";
      }
    }
  }
  if (env.telegram.audioFileId) {
    mediaCache.audioFileId = env.telegram.audioFileId;
    mediaCache.audioType = env.telegram.audioType;
  }
  if (env.telegram.apkFileId) {
    mediaCache.apkFileId = env.telegram.apkFileId;
  }
  return mediaCache;
}

async function saveBotMediaToDb(patch: Partial<CachedMedia>, updatedBy: string): Promise<void> {
  Object.assign(mediaCache, patch);
  if (mongoose.connection.readyState === 1) {
    await BotConfigModel.findOneAndUpdate(
      { key: "zenko_main" },
      { $set: { ...patch, updatedBy } },
      { upsert: true, new: true }
    );
  }
}

export async function callTelegramApi(
  method: string,
  payload: Record<string, unknown>,
  signal?: AbortSignal
): Promise<any> {
  if (!env.telegram.botToken) return null;
  const res = await fetch(
    `https://api.telegram.org/bot${env.telegram.botToken}/${method}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal,
    }
  );
  const data = (await res.json()) as { ok?: boolean; description?: string; result?: unknown };
  if (!data.ok) {
    throw new Error(`Telegram ${method} failed: ${data.description || res.status}`);
  }
  return data.result;
}

async function sendOfficialApk(chatId: number): Promise<void> {
  const media = await syncBotMediaFromDb();
  if (!media.apkFileId) {
    await callTelegramApi("sendMessage", {
      chat_id: chatId,
      text: `⚠️ Official APK is being updated.\n\n📢 Official Channel & Proofs: ${env.telegram.channelUrl}\n💬 Support Chat: @Zenkoboss`,
      disable_web_page_preview: true,
    });
    return;
  }

  await callTelegramApi("sendDocument", {
    chat_id: chatId,
    document: media.apkFileId,
    caption: buildApkCaption(),
    reply_markup: {
      inline_keyboard: [
        [
          { text: "💬 Support (@Zenkoboss)", url: env.telegram.supportChatUrl },
          { text: "📢 Official Channel", url: env.telegram.channelUrl },
        ],
      ],
    },
  });
}

async function sendStartBundle(chatId: number): Promise<void> {
  const media = await syncBotMediaFromDb();
  const keyboard = { inline_keyboard: buildStartInlineKeyboard() };

  if (media.audioFileId) {
    if (media.audioType === "voice") {
      await callTelegramApi("sendVoice", {
        chat_id: chatId,
        voice: media.audioFileId,
        caption: "🎧 Welcome to Zenko! Listen to this quick guide & use the buttons below:",
        reply_markup: keyboard,
      });
    } else {
      await callTelegramApi("sendAudio", {
        chat_id: chatId,
        audio: media.audioFileId,
        caption: "🎧 Welcome to Zenko! Listen to this quick guide & use the buttons below:",
        reply_markup: keyboard,
      });
    }
  } else {
    await callTelegramApi("sendMessage", {
      chat_id: chatId,
      text: "👋 Welcome to Zenko Official Bot!\n\nChoose an option below to download the app, view proofs, or chat with support:",
      reply_markup: keyboard,
    });
  }

  if (env.telegram.autoSendApkOnStart && media.apkFileId) {
    await sendOfficialApk(chatId);
  }
}

function isTelegramAdmin(userId?: number): boolean {
  if (!userId) return false;
  return env.telegram.adminIds.includes(String(userId));
}

export async function handleTelegramUpdate(update: TelegramUpdate): Promise<void> {
  try {
    if (update.callback_query) {
      const cq = update.callback_query;
      const chatId = cq.message?.chat.id;
      if (cq.data === "zenko:download_apk") {
        await callTelegramApi("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: "📲 Sending Official Zenko App...",
        });
        if (chatId) {
          await sendOfficialApk(chatId);
        }
      } else {
        await callTelegramApi("answerCallbackQuery", { callback_query_id: cq.id });
      }
      return;
    }

    const msg = update.message;
    if (!msg) return;
    const chatId = msg.chat.id;
    const senderId = msg.from?.id;
    const text = (msg.text || "").trim();

    if (text === "/myid" || text === "/id") {
      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: `🆔 Your Telegram User ID: \`${senderId ?? chatId}\`\n\nPaste in .env:\n\`TG_ADMIN_IDS=${senderId ?? chatId}\``,
        parse_mode: "Markdown",
      });
      return;
    }

    // Built-in Admin File_ID ("path key") Extractor & Auto-Saver
    if (msg.audio || msg.voice || msg.document) {
      if (!isTelegramAdmin(senderId)) {
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: `⛔ Only authorized admins can upload bot files.\nYour Telegram ID is: ${senderId ?? chatId}`,
        });
        return;
      }

      if (msg.audio) {
        await saveBotMediaToDb(
          { audioFileId: msg.audio.file_id, audioType: "audio" },
          String(senderId)
        );
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: `✅ Audio saved & active immediately!\n\n\`TG_AUDIO_FILE_ID=${msg.audio.file_id}\`\n\`TG_AUDIO_TYPE=audio\``,
          parse_mode: "Markdown",
        });
        return;
      }

      if (msg.voice) {
        await saveBotMediaToDb(
          { audioFileId: msg.voice.file_id, audioType: "voice" },
          String(senderId)
        );
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: `✅ Voice note saved & active immediately!\n\n\`TG_AUDIO_FILE_ID=${msg.voice.file_id}\`\n\`TG_AUDIO_TYPE=voice\``,
          parse_mode: "Markdown",
        });
        return;
      }

      if (msg.document) {
        const fileName = msg.document.file_name || "Zenko.apk";
        await saveBotMediaToDb(
          { apkFileId: msg.document.file_id, apkFileName: fileName },
          String(senderId)
        );
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: `✅ APK/Document (${fileName}) saved & active immediately!\n\n\`TG_APK_FILE_ID=${msg.document.file_id}\``,
          parse_mode: "Markdown",
        });
        return;
      }
    }

    if (text.startsWith("/start")) {
      await sendStartBundle(chatId);
      return;
    }

    if (text.startsWith("/app") || text.startsWith("/download")) {
      await sendOfficialApk(chatId);
      return;
    }

    if (text) {
      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: "Tap a button below or send /start anytime:",
        reply_markup: { inline_keyboard: buildStartInlineKeyboard() },
      });
    }
  } catch (err) {
    console.error("[Zenko TelegramBot] Update error:", err);
  }
}

async function runPollingLoop(): Promise<void> {
  let offset = 0;
  pollingAbort = new AbortController();

  while (pollingActive) {
    try {
      const updates = (await callTelegramApi(
        "getUpdates",
        {
          offset,
          timeout: 25,
          allowed_updates: ["message", "callback_query"],
        },
        pollingAbort.signal
      )) as TelegramUpdate[] | null;

      if (Array.isArray(updates)) {
        for (const u of updates) {
          if (typeof u.update_id === "number") {
            offset = u.update_id + 1;
          }
          await handleTelegramUpdate(u);
        }
      }
    } catch (err) {
      if (!pollingActive) break;
      console.error("[Zenko TelegramBot] Polling retry in 4s:", err instanceof Error ? err.message : err);
      await new Promise((r) => setTimeout(r, 4000));
    }
  }
}

export async function startTelegramBot(): Promise<void> {
  if (!env.telegram.botToken) {
    console.log("[Zenko TelegramBot] TG_BOT_TOKEN not configured — bot inactive.");
    return;
  }

  await syncBotMediaFromDb();

  if (env.telegram.useWebhook) {
    const webhookUrl = `${env.appPublicUrl}/api/telegram/webhook/${env.telegram.webhookSecret}`;
    await callTelegramApi("setWebhook", {
      url: webhookUrl,
      secret_token: env.telegram.webhookSecret,
      allowed_updates: ["message", "callback_query"],
    });
    console.log(`[Zenko TelegramBot] Webhook active at ${webhookUrl}`);
  } else {
    await callTelegramApi("deleteWebhook", { drop_pending_updates: false });
    pollingActive = true;
    void runPollingLoop();
    console.log("[Zenko TelegramBot] Long-polling mode started.");
  }
}

export function stopTelegramBot(): void {
  pollingActive = false;
  pollingAbort?.abort();
  pollingAbort = null;
}

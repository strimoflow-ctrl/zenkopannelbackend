import mongoose from "mongoose";
import { env } from "../config/env";
import { BotConfigModel, type IBotConfig } from "../models/BotConfig";
import {
  TelegramBotDailyStatModel,
  type ITelegramBotDailyStat,
} from "../models/TelegramAnalytics";
import {
  buildBuyProofCaption,
  buildWithdrawalProofCaption,
  renderWithdrawalProofPng,
  type PayoutProofCardInput,
} from "../services/proofCardGenerator";
import {
  evaluateTelegramSpam,
  flushTelegramAnalyticsToDb,
  formatIstDateTime,
  getIstDateKey,
  getTelegramGuardSummary,
  recordTelegramAction,
  startAnalyticsFlushScheduler,
  stopAnalyticsFlushScheduler,
  syncBotBlocksFromDb,
  unblockTelegramUser,
} from "./telegramGuard";

export interface TelegramInlineButton {
  text: string;
  callback_data?: string;
  url?: string;
}

export interface TelegramMediaMessage {
  audio?: { file_id: string; file_name?: string; mime_type?: string };
  voice?: { file_id: string; mime_type?: string };
  document?: { file_id: string; file_name?: string; mime_type?: string };
}

export interface TelegramUpdate {
  update_id?: number;
  message?: TelegramMediaMessage & {
    message_id?: number;
    from?: { id: number; username?: string; first_name?: string };
    chat: { id: number; type?: string };
    text?: string;
    caption?: string;
    reply_to_message?: TelegramMediaMessage;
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

// Armed admin upload state: prevents accidental overwrites when forwarding files
const pendingAdminUpload = new Map<number, { mode: "audio" | "apk"; expiresAt: number }>();

let pollingActive = false;
let pollingAbort: AbortController | null = null;

export function buildStartInlineKeyboard(): TelegramInlineButton[][] {
  return [
    [
      { text: "📲 Download App", callback_data: "zenko:download_apk" },
      { text: "✅ Proofs", url: env.telegram.proofsUrl },
    ],
  ];
}

export function buildApkCaption(): string {
  return [
    "📲 Download this Official Zenko App",
    "",
    "✅ 100% Official & Verified Build",
    `💰 Earn Fixed ${env.rates.fixedCommissionPercent}% Commission on Every Order`,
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

export async function sendTelegramPhotoBuffer(params: {
  chatId: string | number;
  photoBuffer: Buffer;
  filename: string;
  contentType?: string;
  caption?: string;
  parseMode?: "Markdown" | "HTML";
  replyMarkup?: Record<string, unknown>;
}): Promise<any> {
  if (!env.telegram.botToken) return null;
  const form = new FormData();
  form.append("chat_id", String(params.chatId));
  form.append(
    "photo",
    new Blob([new Uint8Array(params.photoBuffer)], {
      type: params.contentType || "image/png",
    }),
    params.filename
  );
  if (params.caption) form.append("caption", params.caption);
  if (params.parseMode) form.append("parse_mode", params.parseMode);
  if (params.replyMarkup) {
    form.append("reply_markup", JSON.stringify(params.replyMarkup));
  }

  const res = await fetch(
    `https://api.telegram.org/bot${env.telegram.botToken}/sendPhoto`,
    { method: "POST", body: form }
  );
  const data = (await res.json()) as {
    ok?: boolean;
    description?: string;
    result?: unknown;
  };
  if (!data.ok) {
    throw new Error(`Telegram sendPhoto failed: ${data.description || res.status}`);
  }
  return data.result;
}

export async function postWithdrawalProofToChannel(
  input: PayoutProofCardInput
): Promise<{ messageId: number } | null> {
  if (!env.telegram.botToken || !env.telegram.proofsChatId) return null;

  const pngBuffer = renderWithdrawalProofPng(input);
  const caption = buildWithdrawalProofCaption(input);

  const result = await sendTelegramPhotoBuffer({
    chatId: env.telegram.proofsChatId,
    photoBuffer: pngBuffer,
    filename: `${input.withdrawNo}_proof.png`,
    caption,
    parseMode: "Markdown",
    replyMarkup: {
      inline_keyboard: [
        [
          {
            text: "📲 Download Zenko App",
            url: `https://t.me/${env.telegram.botUsername}?start=proof`,
          },
        ],
      ],
    },
  });

  const msgId = Number(result?.message_id || 0);
  return msgId > 0 ? { messageId: msgId } : null;
}

async function sendOfficialApk(chatId: number): Promise<void> {
  const media = await syncBotMediaFromDb();
  if (!media.apkFileId) {
    await callTelegramApi("sendMessage", {
      chat_id: chatId,
      text: "⚠️ Official APK is being updated. Please check back in a moment.",
      reply_markup: {
        inline_keyboard: [[{ text: "✅ Proofs", url: env.telegram.proofsUrl }]],
      },
      disable_web_page_preview: true,
    });
    return;
  }

  await callTelegramApi("sendDocument", {
    chat_id: chatId,
    document: media.apkFileId,
    caption: buildApkCaption(),
    reply_markup: {
      inline_keyboard: [[{ text: "✅ Proofs", url: env.telegram.proofsUrl }]],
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

export function isTelegramAdmin(userId?: number): boolean {
  if (!userId) return false;
  return env.telegram.adminIds.includes(String(userId));
}

export function getPendingAdminMode(userId?: number): "audio" | "apk" | null {
  if (!userId) return null;
  const entry = pendingAdminUpload.get(userId);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    pendingAdminUpload.delete(userId);
    return null;
  }
  return entry.mode;
}

async function applyAdminMediaUpdate(params: {
  chatId: number;
  adminId: number;
  mode: "audio" | "apk";
  mediaMsg: TelegramMediaMessage;
}): Promise<boolean> {
  const { chatId, adminId, mode, mediaMsg } = params;

  if (mode === "audio") {
    if (mediaMsg.audio) {
      await saveBotMediaToDb(
        { audioFileId: mediaMsg.audio.file_id, audioType: "audio" },
        String(adminId)
      );
      pendingAdminUpload.delete(adminId);
      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: `✅ Official Audio updated!\n\n\`TG_AUDIO_FILE_ID=${mediaMsg.audio.file_id}\`\n\`TG_AUDIO_TYPE=audio\``,
        parse_mode: "Markdown",
      });
      return true;
    }
    if (mediaMsg.voice) {
      await saveBotMediaToDb(
        { audioFileId: mediaMsg.voice.file_id, audioType: "voice" },
        String(adminId)
      );
      pendingAdminUpload.delete(adminId);
      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: `✅ Official Voice guide updated!\n\n\`TG_AUDIO_FILE_ID=${mediaMsg.voice.file_id}\`\n\`TG_AUDIO_TYPE=voice\``,
        parse_mode: "Markdown",
      });
      return true;
    }
    await callTelegramApi("sendMessage", {
      chat_id: chatId,
      text: "⚠️ Please send an Audio or Voice file for /setaudio (or send /cancel).",
    });
    return true;
  }

  if (mode === "apk") {
    if (mediaMsg.document) {
      const fileName = mediaMsg.document.file_name || "Zenko.apk";
      await saveBotMediaToDb(
        { apkFileId: mediaMsg.document.file_id, apkFileName: fileName },
        String(adminId)
      );
      pendingAdminUpload.delete(adminId);
      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: `✅ Official APK updated (${fileName})!\n\n\`TG_APK_FILE_ID=${mediaMsg.document.file_id}\``,
        parse_mode: "Markdown",
      });
      return true;
    }
    await callTelegramApi("sendMessage", {
      chat_id: chatId,
      text: "⚠️ Please send an .apk Document file for /setapk (or send /cancel).",
    });
    return true;
  }

  return false;
}

export async function handleTelegramUpdate(update: TelegramUpdate): Promise<void> {
  try {
    if (update.callback_query) {
      const cq = update.callback_query;
      const chatId = cq.message?.chat.id;
      const senderId = cq.from.id;
      const adminUser = isTelegramAdmin(senderId);
      const isDownloadClick = cq.data === "zenko:download_apk";

      const spam = evaluateTelegramSpam({
        userId: senderId,
        isHeavyAction: isDownloadClick,
        isAdmin: adminUser,
      });

      if (spam.decision === "blocked_silent" || spam.decision === "cooldown_drop") {
        await callTelegramApi("answerCallbackQuery", { callback_query_id: cq.id }).catch(() => {});
        return;
      }
      if (spam.decision === "warn") {
        recordTelegramAction({
          userId: senderId,
          username: cq.from.username,
          action: "spam_warning",
        });
        await callTelegramApi("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: "⚠️ Please don't spam!",
          show_alert: true,
        }).catch(() => {});
        if (chatId) {
          await callTelegramApi("sendMessage", {
            chat_id: chatId,
            text: `⚠️ Don't spam! Please wait a few seconds before tapping again.\n(Warning ${spam.strikes}/${spam.warningLimit} — Continued spamming will block your ID for ${env.telegram.spamBlockHours} hours.)`,
          }).catch(() => {});
        }
        return;
      }
      if (spam.decision === "block_now") {
        recordTelegramAction({
          userId: senderId,
          username: cq.from.username,
          action: "blocked_24h",
        });
        await callTelegramApi("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: `🚫 Blocked for ${env.telegram.spamBlockHours}h due to spamming.`,
          show_alert: true,
        }).catch(() => {});
        if (chatId && spam.blockedUntil) {
          await callTelegramApi("sendMessage", {
            chat_id: chatId,
            text: `🚫 You have been blocked for ${env.telegram.spamBlockHours} hours due to repeated spamming.\n\n⏳ Unblocks at: ${formatIstDateTime(spam.blockedUntil)}`,
          }).catch(() => {});
        }
        return;
      }

      if (isDownloadClick) {
        recordTelegramAction({
          userId: senderId,
          username: cq.from.username,
          action: "download_apk",
        });
        await callTelegramApi("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: "📲 Sending Official Zenko App...",
        });
        if (chatId) {
          await sendOfficialApk(chatId);
        }
      } else {
        recordTelegramAction({
          userId: senderId,
          username: cq.from.username,
          action: "other",
        });
        await callTelegramApi("answerCallbackQuery", { callback_query_id: cq.id });
      }
      return;
    }

    const msg = update.message;
    if (!msg) return;
    const chatId = msg.chat.id;
    const senderId = msg.from?.id;
    const text = (msg.text || "").trim();
    const caption = (msg.caption || "").trim();
    const cmd = (text || caption).split(/\s+/)[0].toLowerCase();

    // Admin-only commands (strictly guarded — normal forwards never overwrite anything!)
    if (
      cmd === "/setapk" ||
      cmd === "/setaudio" ||
      cmd === "/cancel" ||
      cmd === "/botstatus" ||
      cmd === "/admin" ||
      cmd === "/unblock" ||
      cmd === "/testproof" ||
      cmd === "/testbuyproof"
    ) {
      if (!isTelegramAdmin(senderId)) {
        if (senderId) {
          const spam = evaluateTelegramSpam({
            userId: senderId,
            isHeavyAction: false,
            isAdmin: false,
          });
          if (spam.decision === "blocked_silent" || spam.decision === "cooldown_drop") {
            return;
          }
          if (spam.decision === "block_now" && spam.blockedUntil) {
            recordTelegramAction({
              userId: senderId,
              username: msg.from?.username,
              firstName: msg.from?.first_name,
              action: "blocked_24h",
            });
            await callTelegramApi("sendMessage", {
              chat_id: chatId,
              text: `🚫 You have been blocked for ${env.telegram.spamBlockHours} hours due to repeated spamming.\n\n⏳ Unblocks at: ${formatIstDateTime(spam.blockedUntil)}`,
            });
            return;
          }
        }
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: "⛔ Unauthorized. Only the bot admin can use this command.",
        });
        return;
      }

      const adminId = senderId!;
      if (cmd === "/cancel") {
        pendingAdminUpload.delete(adminId);
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: "✅ Pending upload mode cancelled. Existing Audio & APK remain unchanged.",
        });
        return;
      }

      if (cmd === "/unblock") {
        const targetRaw = text.split(/\s+/)[1] || "";
        const targetId = Number(targetRaw);
        if (!Number.isInteger(targetId) || targetId <= 0) {
          await callTelegramApi("sendMessage", {
            chat_id: chatId,
            text: "Usage: `/unblock <telegramUserId>`",
            parse_mode: "Markdown",
          });
          return;
        }
        const ok = await unblockTelegramUser(targetId);
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: ok
            ? `✅ Unblocked Telegram user \`${targetId}\`.`
            : `ℹ️ User \`${targetId}\` was not blocked.`,
          parse_mode: "Markdown",
        });
        return;
      }

      if (cmd === "/testproof") {
        const posted = await postWithdrawalProofToChannel({
          withdrawNo: `WD-${Date.now().toString().slice(-6)}`,
          amount: 4500,
          accountHolder: "RAHUL SHARMA",
          bankName: "HDFC Bank",
          accountNumber: "50100234567890",
          ifscCode: "HDFC0001234",
          bankUtr: "636319847210",
          settledAt: new Date(),
        });
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: posted
            ? `✅ Sample proof card posted to ${env.telegram.proofsChatId} (msg #${posted.messageId}).`
            : "⚠️ Channel posting is not configured.",
        });
        return;
      }

      if (cmd === "/testbuyproof") {
        const sampleImg = renderWithdrawalProofPng({
          withdrawNo: `ZKINR${Date.now().toString().slice(-6)}`,
          amount: 1000,
          accountHolder: "AARAV VERMA",
          bankName: "SBI UPI",
          accountNumber: "9876543210",
          ifscCode: "SBIN0001234",
          bankUtr: "636319847210",
          settledAt: new Date(),
        });
        const caption = buildBuyProofCaption({
          orderNo: `ZKINR${Date.now().toString().slice(-6)}`,
          buyerName: "Aarav Verma",
          buyerPhone: "9876543210",
          payAmount: 1000,
          commissionAmount: 100,
          totalWalletCredit: 1100,
          utr: "636319847210",
          verifiedAt: new Date(),
        });
        const sent = await sendTelegramPhotoBuffer({
          chatId: env.telegram.proofsChatId,
          photoBuffer: sampleImg,
          filename: "sample_buy_proof.png",
          contentType: "image/png",
          caption,
          parseMode: "Markdown",
          replyMarkup: {
            inline_keyboard: [
              [
                {
                  text: "📲 Download Zenko App",
                  url: `https://t.me/${env.telegram.botUsername}?start=buy_proof`,
                },
              ],
            ],
          },
        });
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: sent?.message_id
            ? `✅ Sample Buy Proof posted to ${env.telegram.proofsChatId} (msg #${sent.message_id}).`
            : "⚠️ Channel posting is not configured.",
        });
        return;
      }

      if (cmd === "/botstatus" || cmd === "/admin") {
        const media = await syncBotMediaFromDb();
        const ramSummary = getTelegramGuardSummary();
        let dbStartsToday = 0;
        let dbDownloadsToday = 0;
        if (mongoose.connection.readyState === 1) {
          const todayDoc = await TelegramBotDailyStatModel.findOne({
            dateKey: getIstDateKey(),
          }).lean<ITelegramBotDailyStat | null>();
          dbStartsToday = todayDoc?.starts ?? 0;
          dbDownloadsToday = todayDoc?.downloadClicks ?? 0;
        }
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: [
            "🛠 *Zenko Bot Admin Panel*",
            "",
            `🎧 Audio: ${media.audioFileId ? `Set (${media.audioType})` : "Not set"}`,
            `📦 APK: ${media.apkFileId ? `Set (${media.apkFileName})` : "Not set"}`,
            "",
            "📊 *Today's Bot Stats (DB + RAM Buffer):*",
            `• Starts: ${dbStartsToday + ramSummary.pendingStartsToday}`,
            `• App Downloads Clicked: ${dbDownloadsToday + ramSummary.pendingDownloadsToday}`,
            `• Pending Batch Users: ${ramSummary.pendingUsers} (flushes every ${env.telegram.analyticsFlushMinutes}m)`,
            `• Active 24h Blocked IDs: ${ramSummary.activeBlockedUsers}`,
            "",
            "*Admin Commands:*",
            "• `/setaudio` — Update welcome Audio/Voice",
            "• `/setapk` — Update official APK build",
            "• `/testproof` — Post sample sell proof to channel",
            "• `/testbuyproof` — Post sample buy proof to channel",
            "• `/unblock <userId>` — Remove 24h spam block",
            "• `/cancel` — Cancel pending upload",
          ].join("\n"),
          parse_mode: "Markdown",
        });
        return;
      }

      const mode: "audio" | "apk" = cmd === "/setapk" ? "apk" : "audio";

      // Support 1-step caption on forwarded/uploaded media OR reply to existing media
      if (msg.audio || msg.voice || msg.document) {
        await applyAdminMediaUpdate({ chatId, adminId, mode, mediaMsg: msg });
        return;
      }
      if (msg.reply_to_message && (msg.reply_to_message.audio || msg.reply_to_message.voice || msg.reply_to_message.document)) {
        await applyAdminMediaUpdate({
          chatId,
          adminId,
          mode,
          mediaMsg: msg.reply_to_message,
        });
        return;
      }

      // 2-step armed mode (expires in 5 minutes so accidental forwards later never overwrite)
      pendingAdminUpload.set(adminId, {
        mode,
        expiresAt: Date.now() + 5 * 60_000,
      });
      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text:
          mode === "apk"
            ? "📦 *APK Update Armed (5 min)*\nSend or forward the new `.apk` file now.\nSend `/cancel` anytime to abort."
            : "🎧 *Audio Update Armed (5 min)*\nSend or forward the Audio / Voice file now.\nSend `/cancel` anytime to abort.",
        parse_mode: "Markdown",
      });
      return;
    }

    // Handle media ONLY if admin explicitly armed /setapk or /setaudio (ignore accidental forwards!)
    if (msg.audio || msg.voice || msg.document) {
      if (isTelegramAdmin(senderId)) {
        const armedMode = getPendingAdminMode(senderId);
        if (armedMode) {
          await applyAdminMediaUpdate({
            chatId,
            adminId: senderId!,
            mode: armedMode,
            mediaMsg: msg,
          });
          return;
        }
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: "ℹ️ File ignored so nothing gets overwritten by mistake.\nUse `/setapk` or `/setaudio` first when you want to update bot files.",
          parse_mode: "Markdown",
        });
        return;
      }
    }

    const isHeavyCmd =
      text.startsWith("/start") ||
      text.startsWith("/app") ||
      text.startsWith("/download");

    if (senderId) {
      const spam = evaluateTelegramSpam({
        userId: senderId,
        isHeavyAction: isHeavyCmd,
        isAdmin: isTelegramAdmin(senderId),
      });

      if (spam.decision === "blocked_silent" || spam.decision === "cooldown_drop") {
        return;
      }
      if (spam.decision === "warn") {
        recordTelegramAction({
          userId: senderId,
          username: msg.from?.username,
          firstName: msg.from?.first_name,
          action: "spam_warning",
        });
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: `⚠️ Don't spam! Please slow down and wait a few seconds.\n(Warning ${spam.strikes}/${spam.warningLimit} — Continued spamming will block your ID for ${env.telegram.spamBlockHours} hours.)`,
        });
        return;
      }
      if (spam.decision === "block_now" && spam.blockedUntil) {
        recordTelegramAction({
          userId: senderId,
          username: msg.from?.username,
          firstName: msg.from?.first_name,
          action: "blocked_24h",
        });
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: `🚫 You have been blocked for ${env.telegram.spamBlockHours} hours due to repeated spamming.\n\n⏳ Unblocks at: ${formatIstDateTime(spam.blockedUntil)}`,
        });
        return;
      }
    }

    if (text.startsWith("/start")) {
      if (senderId) {
        recordTelegramAction({
          userId: senderId,
          username: msg.from?.username,
          firstName: msg.from?.first_name,
          action: "start",
        });
      }
      await sendStartBundle(chatId);
      return;
    }

    if (text.startsWith("/app") || text.startsWith("/download")) {
      if (senderId) {
        recordTelegramAction({
          userId: senderId,
          username: msg.from?.username,
          firstName: msg.from?.first_name,
          action: "download_apk",
        });
      }
      await sendOfficialApk(chatId);
      return;
    }

    if (text) {
      if (senderId) {
        recordTelegramAction({
          userId: senderId,
          username: msg.from?.username,
          firstName: msg.from?.first_name,
          action: "other",
        });
      }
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
  const loadedBlocks = await syncBotBlocksFromDb().catch(() => 0);
  startAnalyticsFlushScheduler();
  console.log(
    `[Zenko TelegramBot] Guard active (${loadedBlocks} blocked IDs synced, ${env.telegram.analyticsFlushMinutes}m batch MongoDB flush).`
  );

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

export async function stopTelegramBot(): Promise<void> {
  pollingActive = false;
  pollingAbort?.abort();
  pollingAbort = null;
  stopAnalyticsFlushScheduler();
  await flushTelegramAnalyticsToDb();
}

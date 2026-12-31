import mongoose, { Schema, type Document } from "mongoose";

export interface ITelegramBotUser extends Document {
  telegramUserId: number;
  username: string;
  firstName: string;
  starts: number;
  downloadClicks: number;
  otherActions: number;
  spamWarnings: number;
  blocksCount: number;
  blockedUntil: Date | null;
  blockReason: string;
  lastAction: string;
  firstSeenAt: Date;
  lastSeenAt: Date;
}

const telegramBotUserSchema = new Schema<ITelegramBotUser>(
  {
    telegramUserId: { type: Number, required: true, unique: true, index: true },
    username: { type: String, default: "" },
    firstName: { type: String, default: "" },
    starts: { type: Number, default: 0 },
    downloadClicks: { type: Number, default: 0 },
    otherActions: { type: Number, default: 0 },
    spamWarnings: { type: Number, default: 0 },
    blocksCount: { type: Number, default: 0 },
    blockedUntil: { type: Date, default: null, index: true },
    blockReason: { type: String, default: "" },
    lastAction: { type: String, default: "start" },
    firstSeenAt: { type: Date, default: () => new Date() },
    lastSeenAt: { type: Date, default: () => new Date(), index: true },
  },
  { timestamps: true }
);

export const TelegramBotUserModel =
  mongoose.models.TelegramBotUser ||
  mongoose.model<ITelegramBotUser>("TelegramBotUser", telegramBotUserSchema);

export interface ITelegramBotDailyStat extends Document {
  dateKey: string;
  starts: number;
  downloadClicks: number;
  otherActions: number;
  spamWarnings: number;
  blocksCount: number;
  flushesCount: number;
  lastFlushedAt: Date;
}

const telegramBotDailyStatSchema = new Schema<ITelegramBotDailyStat>(
  {
    dateKey: { type: String, required: true, unique: true, index: true },
    starts: { type: Number, default: 0 },
    downloadClicks: { type: Number, default: 0 },
    otherActions: { type: Number, default: 0 },
    spamWarnings: { type: Number, default: 0 },
    blocksCount: { type: Number, default: 0 },
    flushesCount: { type: Number, default: 0 },
    lastFlushedAt: { type: Date, default: () => new Date() },
  },
  { timestamps: true }
);

export const TelegramBotDailyStatModel =
  mongoose.models.TelegramBotDailyStat ||
  mongoose.model<ITelegramBotDailyStat>(
    "TelegramBotDailyStat",
    telegramBotDailyStatSchema
  );

import mongoose, { Schema, type Document } from "mongoose";

export interface ITelegramBotUser extends Document {
  telegramUserId: number;
  username: string;
  firstName: string;
  blockedUntil: Date | null;
  blockReason: string;
  firstSeenAt: Date;
  lastSeenAt: Date;
}

const telegramBotUserSchema = new Schema<ITelegramBotUser>(
  {
    telegramUserId: { type: Number, required: true, unique: true, index: true },
    username: { type: String, default: "" },
    firstName: { type: String, default: "" },
    blockedUntil: { type: Date, default: null, index: true },
    blockReason: { type: String, default: "" },
    firstSeenAt: { type: Date, default: () => new Date() },
    lastSeenAt: { type: Date, default: () => new Date(), index: true },
  },
  { timestamps: true }
);

export const TelegramBotUserModel =
  mongoose.models.TelegramBotUser ||
  mongoose.model<ITelegramBotUser>("TelegramBotUser", telegramBotUserSchema);

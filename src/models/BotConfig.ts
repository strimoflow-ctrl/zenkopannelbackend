import mongoose, { Schema, type Document } from "mongoose";

export interface IBotConfig extends Document {
  key: string;
  audioFileId: string;
  audioType: "audio" | "voice";
  apkFileId: string;
  apkFileName: string;
  updatedBy: string;
  updatedAt: Date;
}

const botConfigSchema = new Schema<IBotConfig>(
  {
    key: { type: String, required: true, unique: true, default: "zenko_main" },
    audioFileId: { type: String, default: "" },
    audioType: { type: String, enum: ["audio", "voice"], default: "audio" },
    apkFileId: { type: String, default: "" },
    apkFileName: { type: String, default: "Zenko.apk" },
    updatedBy: { type: String, default: "" },
  },
  { timestamps: true }
);

export const BotConfigModel =
  mongoose.models.BotConfig ||
  mongoose.model<IBotConfig>("BotConfig", botConfigSchema);

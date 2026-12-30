import mongoose, { Schema, type Document } from "mongoose";

export interface IBannedIp extends Document {
  ip: string;
  reason: string;
  signupBurstCount: number;
  bannedAt: Date;
  expiresAt?: Date | null;
}

const bannedIpSchema = new Schema<IBannedIp>(
  {
    ip: { type: String, required: true, unique: true, index: true },
    reason: { type: String, required: true },
    signupBurstCount: { type: Number, default: 0 },
    bannedAt: { type: Date, default: Date.now },
    expiresAt: { type: Date, default: null },
  },
  { timestamps: true }
);

export const BannedIpModel =
  mongoose.models.BannedIp ||
  mongoose.model<IBannedIp>("BannedIp", bannedIpSchema);

import mongoose, { Schema, type Document } from "mongoose";

export interface IUser extends Document {
  uid: string;
  name: string;
  phone: string;
  passwordHash: string;
  pinHash?: string | null;
  refCode: string;
  referredBy?: string | null;
  l1Upline?: string | null;
  l2Upline?: string | null;
  l3Upline?: string | null;
  walletBalance: number;
  lockedBalance: number;
  totalCommissionEarned: number;
  totalWithdrawn: number;
  totalReferralBonus: number;
  status: "ACTIVE" | "FROZEN" | "BANNED";
  failedLoginAttempts: number;
  lockUntil?: Date | null;
  signupIp: string;
  signupSubnet?: string;
  lastLoginIp: string;
  deviceId: string;
  deviceFingerprint: string;
  deviceModel: string;
  deviceManufacturer: string;
  osVersion: string;
  appVersion: string;
  ipHistory: string[];
  deviceHistory: Array<{
    deviceId: string;
    deviceModel: string;
    osVersion: string;
    ip: string;
    seenAt: Date;
  }>;
  riskFlags: string[];
  createdAt: Date;
  updatedAt: Date;
}

const userSchema = new Schema<IUser>(
  {
    uid: { type: String, required: true, unique: true, index: true },
    name: { type: String, required: true, trim: true, maxlength: 80 },
    phone: { type: String, required: true, unique: true, index: true },
    passwordHash: { type: String, required: true },
    pinHash: { type: String, default: null },
    refCode: { type: String, required: true, unique: true, index: true },
    referredBy: { type: String, default: null, index: true },
    l1Upline: { type: String, default: null, index: true },
    l2Upline: { type: String, default: null, index: true },
    l3Upline: { type: String, default: null, index: true },
    walletBalance: { type: Number, default: 0, min: 0 },
    lockedBalance: { type: Number, default: 0, min: 0 },
    totalCommissionEarned: { type: Number, default: 0, min: 0 },
    totalWithdrawn: { type: Number, default: 0, min: 0 },
    totalReferralBonus: { type: Number, default: 0, min: 0 },
    status: {
      type: String,
      enum: ["ACTIVE", "FROZEN", "BANNED"],
      default: "ACTIVE",
    },
    failedLoginAttempts: { type: Number, default: 0 },
    lockUntil: { type: Date, default: null },
    signupIp: { type: String, required: true, index: true },
    signupSubnet: { type: String, default: "", index: true },
    lastLoginIp: { type: String, required: true },
    deviceId: { type: String, default: "", index: true },
    deviceFingerprint: { type: String, required: true, index: true },
    deviceModel: { type: String, default: "Unknown" },
    deviceManufacturer: { type: String, default: "Unknown" },
    osVersion: { type: String, default: "Android" },
    appVersion: { type: String, default: "1.0.0" },
    ipHistory: { type: [String], default: [] },
    deviceHistory: {
      type: [
        {
          deviceId: String,
          deviceModel: String,
          osVersion: String,
          ip: String,
          seenAt: Date,
        },
      ],
      default: [],
    },
    riskFlags: { type: [String], default: [] },
  },
  { timestamps: true }
);

userSchema.index({ createdAt: -1 });
userSchema.index({ name: 1, createdAt: -1 });

export const UserModel =
  mongoose.models.User || mongoose.model<IUser>("User", userSchema);

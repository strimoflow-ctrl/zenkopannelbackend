import mongoose, { Schema, type Document } from "mongoose";

export interface IOrder extends Document {
  orderNo: string;
  userId: string;
  assetType: "INR" | "USDT";
  payAmount: number;
  commissionPercent: number;
  commissionAmount: number;
  totalWalletCredit: number;
  gatewayUpiId: string;
  gatewayQrData: string;
  gatewayOrderId?: string | null;
  gatewayFee?: number;
  gatewayCodeUrl?: string | null;
  usdtAddress: string;
  usdtNetwork: string;
  utr?: string | null;
  utrSubmittedAt?: Date | null;
  screenshotUrl?: string | null;
  screenshotKey?: string | null;
  screenshotStorage?: "r2" | "local" | null;
  status: "PENDING" | "VERIFYING" | "VERIFIED" | "REJECTED";
  rejectionReason?: string | null;
  ipAddress: string;
  deviceId: string;
  verifiedAt?: Date | null;
  rejectedAt?: Date | null;
  proofPostedAt?: Date | null;
  proofChannelMsgId?: number | null;
  createdAt: Date;
}

const orderSchema = new Schema<IOrder>(
  {
    orderNo: { type: String, required: true, unique: true, index: true },
    userId: { type: String, required: true, index: true },
    assetType: { type: String, enum: ["INR", "USDT"], required: true },
    payAmount: { type: Number, required: true, min: 1 },
    commissionPercent: { type: Number, required: true, default: 10 },
    commissionAmount: { type: Number, required: true, min: 0 },
    totalWalletCredit: { type: Number, required: true, min: 1 },
    gatewayUpiId: { type: String, required: true },
    gatewayQrData: { type: String, required: true },
    gatewayOrderId: { type: String, default: null },
    gatewayFee: { type: Number, default: 0 },
    gatewayCodeUrl: { type: String, default: null, select: false },
    usdtAddress: { type: String, default: "" },
    usdtNetwork: { type: String, default: "TRC20" },
    utr: { type: String, default: undefined },
    utrSubmittedAt: { type: Date, default: null },
    screenshotUrl: { type: String, default: null },
    screenshotKey: { type: String, default: null, select: false },
    screenshotStorage: {
      type: String,
      enum: ["r2", "local", null],
      default: null,
      select: false,
    },
    status: {
      type: String,
      enum: ["PENDING", "VERIFYING", "VERIFIED", "REJECTED"],
      default: "PENDING",
      index: true,
    },
    rejectionReason: { type: String, default: null },
    ipAddress: { type: String, default: "" },
    deviceId: { type: String, default: "" },
    verifiedAt: { type: Date, default: null },
    rejectedAt: { type: Date, default: null },
    proofPostedAt: { type: Date, default: null },
    proofChannelMsgId: { type: Number, default: null },
  },
  { timestamps: true }
);

// Global unique UTR guard & fast per-user compound indexes
orderSchema.index({ utr: 1 }, { unique: true, sparse: true });
orderSchema.index({ userId: 1, createdAt: -1 });
orderSchema.index({ userId: 1, status: 1 });

export const OrderModel =
  mongoose.models.Order || mongoose.model<IOrder>("Order", orderSchema);

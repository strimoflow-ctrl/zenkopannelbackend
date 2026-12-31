import mongoose, { Schema, type Document } from "mongoose";

export interface IWithdrawal extends Document {
  withdrawNo: string;
  userId: string;
  bankId: string;
  bankSnapshot: {
    bankName: string;
    accountHolder: string;
    accountNumberMasked: string;
    accountNumberFull: string;
    ifscCode: string;
    upiId: string;
  };
  amount: number;
  status: "PENDING" | "PROCESSING" | "PAID" | "REJECTED";
  bankUtr?: string | null;
  failureReason?: string | null;
  ipAddress: string;
  deviceId: string;
  settledAt?: Date | null;
  proofPostedAt?: Date | null;
  proofChannelMsgId?: number | null;
  createdAt: Date;
}

const withdrawalSchema = new Schema<IWithdrawal>(
  {
    withdrawNo: { type: String, required: true, unique: true, index: true },
    userId: { type: String, required: true, index: true },
    bankId: { type: String, required: true },
    bankSnapshot: {
      bankName: { type: String, required: true },
      accountHolder: { type: String, required: true },
      accountNumberMasked: { type: String, required: true },
      accountNumberFull: { type: String, required: true },
      ifscCode: { type: String, required: true },
      upiId: { type: String, required: true },
    },
    amount: { type: Number, required: true, min: 1 },
    status: {
      type: String,
      enum: ["PENDING", "PROCESSING", "PAID", "REJECTED"],
      default: "PENDING",
      index: true,
    },
    bankUtr: { type: String, default: null },
    failureReason: { type: String, default: null },
    ipAddress: { type: String, default: "" },
    deviceId: { type: String, default: "" },
    settledAt: { type: Date, default: null },
    proofPostedAt: { type: Date, default: null },
    proofChannelMsgId: { type: Number, default: null },
  },
  { timestamps: true }
);

withdrawalSchema.index({ userId: 1, createdAt: -1 });
withdrawalSchema.index({ userId: 1, status: 1 });

export const WithdrawalModel =
  mongoose.models.Withdrawal ||
  mongoose.model<IWithdrawal>("Withdrawal", withdrawalSchema);

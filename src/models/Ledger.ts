import mongoose, { Schema, type Document } from "mongoose";

export interface ILedger extends Document {
  userId: string;
  type:
    | "ORDER_PRINCIPAL"
    | "ORDER_COMMISSION"
    | "REFERRAL_BONUS"
    | "WITHDRAW_LOCK"
    | "WITHDRAW_PAID"
    | "WITHDRAW_REFUND";
  amount: number;
  balanceBefore: number;
  balanceAfter: number;
  refId: string;
  note: string;
  createdAt: Date;
}

const ledgerSchema = new Schema<ILedger>(
  {
    userId: { type: String, required: true, index: true },
    type: {
      type: String,
      enum: [
        "ORDER_PRINCIPAL",
        "ORDER_COMMISSION",
        "REFERRAL_BONUS",
        "WITHDRAW_LOCK",
        "WITHDRAW_PAID",
        "WITHDRAW_REFUND",
      ],
      required: true,
    },
    amount: { type: Number, required: true },
    balanceBefore: { type: Number, required: true },
    balanceAfter: { type: Number, required: true },
    refId: { type: String, required: true, index: true },
    note: { type: String, required: true },
  },
  { timestamps: true }
);

ledgerSchema.index({ userId: 1, createdAt: -1 });

export const LedgerModel =
  mongoose.models.Ledger || mongoose.model<ILedger>("Ledger", ledgerSchema);

export interface ISecurityLog extends Document {
  userId?: string | null;
  phone?: string | null;
  event: string;
  ip: string;
  deviceId: string;
  deviceModel: string;
  deviceFingerprint: string;
  detail: string;
  createdAt: Date;
}

const securityLogSchema = new Schema<ISecurityLog>(
  {
    userId: { type: String, default: null, index: true },
    phone: { type: String, default: null, index: true },
    event: { type: String, required: true, index: true },
    ip: { type: String, required: true, index: true },
    deviceId: { type: String, default: "" },
    deviceModel: { type: String, default: "" },
    deviceFingerprint: { type: String, default: "" },
    detail: { type: String, default: "" },
  },
  { timestamps: true }
);

export const SecurityLogModel =
  mongoose.models.SecurityLog ||
  mongoose.model<ISecurityLog>("SecurityLog", securityLogSchema);

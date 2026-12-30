import mongoose, { Schema, type Document } from "mongoose";

export interface IBankAccount extends Document {
  userId: string;
  bankName: string;
  accountHolder: string;
  accountNumber: string;
  ifscCode: string;
  upiId: string;
  isPrimary: boolean;
  createdAt: Date;
}

const bankAccountSchema = new Schema<IBankAccount>(
  {
    userId: { type: String, required: true, index: true },
    bankName: { type: String, required: true, trim: true, maxlength: 80 },
    accountHolder: { type: String, required: true, trim: true, maxlength: 80 },
    accountNumber: { type: String, required: true, trim: true },
    ifscCode: { type: String, required: true, uppercase: true, trim: true },
    upiId: { type: String, required: true, trim: true },
    isPrimary: { type: Boolean, default: false },
  },
  { timestamps: true }
);

bankAccountSchema.index({ userId: 1, accountNumber: 1 }, { unique: true });
bankAccountSchema.index({ userId: 1, isPrimary: -1, createdAt: -1 });

export const BankAccountModel =
  mongoose.models.BankAccount ||
  mongoose.model<IBankAccount>("BankAccount", bankAccountSchema);

import { env, round2 } from "../config/env";
import { LedgerModel } from "../models/Ledger";
import { OrderModel } from "../models/Order";
import { UserModel } from "../models/User";
import { WithdrawalModel } from "../models/Withdrawal";
import { invalidateUserCaches } from "../utils/cache";
import {
  isMerchantGatewayConfigured,
  queryGatewayPayIn,
} from "./merchantGateway";
import { postWithdrawalProofToChannel } from "../bot/telegramBot";

const userLocks = new Map<string, Promise<unknown>>();

/**
 * Per-user async mutex ensuring sequential execution of wallet credits & debits.
 */
export async function withUserLock<T>(userId: string, fn: () => Promise<T>): Promise<T> {
  const previous = userLocks.get(userId) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });

  const chained = previous.then(() => gate);
  userLocks.set(userId, chained);

  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (userLocks.get(userId) === chained) {
      userLocks.delete(userId);
    }
  }
}

export function calculateFixedCommission(payAmount: number): {
  commissionPercent: number;
  commissionAmount: number;
  totalWalletCredit: number;
} {
  const pct = env.rates.fixedCommissionPercent;
  const commissionAmount = round2((payAmount * pct) / 100);
  const totalWalletCredit = round2(payAmount + commissionAmount);
  return { commissionPercent: pct, commissionAmount, totalWalletCredit };
}

/**
 * Atomically verifies an order and credits Principal + 10% Commission to user's wallet.
 * Idempotent: if already VERIFIED, returns early without double crediting.
 * Supports gateway `realAmount` as source of truth when actual paid amount differs.
 */
export async function verifyAndCreditOrderAtomic(params: {
  orderNo: string;
  utr?: string;
  actualPaidAmount?: number;
  gatewayOrderId?: string;
  gatewayFee?: number;
}): Promise<{ ok: boolean; alreadyVerified?: boolean; error?: string }> {
  const initialOrder = await OrderModel.findOne({ orderNo: params.orderNo });
  if (!initialOrder) {
    return { ok: false, error: "Order not found" };
  }

  return withUserLock(initialOrder.userId, async () => {
    const order = await OrderModel.findOne({ orderNo: params.orderNo });
    if (!order) return { ok: false, error: "Order not found" };
    if (order.status === "VERIFIED") {
      return { ok: true, alreadyVerified: true };
    }
    if (order.status === "REJECTED") {
      return { ok: false, error: "Order was already rejected" };
    }

    const user = await UserModel.findOne({ uid: order.userId });
    if (!user) return { ok: false, error: "User not found" };

    // Use gateway realAmount as source of truth if provided & positive
    const paidAmount =
      typeof params.actualPaidAmount === "number" &&
      Number.isFinite(params.actualPaidAmount) &&
      params.actualPaidAmount > 0
        ? round2(params.actualPaidAmount)
        : order.payAmount;

    if (paidAmount !== order.payAmount) {
      const recalculated = calculateFixedCommission(paidAmount);
      order.payAmount = paidAmount;
      order.commissionAmount = recalculated.commissionAmount;
      order.totalWalletCredit = recalculated.totalWalletCredit;
    }

    const balBefore = user.walletBalance;
    const balAfterPrincipal = round2(balBefore + order.payAmount);
    const balAfterCommission = round2(balAfterPrincipal + order.commissionAmount);

    user.walletBalance = balAfterCommission;
    user.totalCommissionEarned = round2(user.totalCommissionEarned + order.commissionAmount);
    await user.save();

    order.status = "VERIFIED";
    if (params.utr && !order.utr) {
      order.utr = params.utr.trim();
    }
    if (params.gatewayOrderId) {
      order.gatewayOrderId = params.gatewayOrderId.trim();
    }
    if (typeof params.gatewayFee === "number" && Number.isFinite(params.gatewayFee)) {
      order.gatewayFee = round2(params.gatewayFee);
    }
    order.rejectionReason = null;
    order.rejectedAt = null;
    order.verifiedAt = new Date();
    await order.save();

    await LedgerModel.create([
      {
        userId: user.uid,
        type: "ORDER_PRINCIPAL",
        amount: order.payAmount,
        balanceBefore: balBefore,
        balanceAfter: balAfterPrincipal,
        refId: order.orderNo,
        note: `Order principal credited (${order.assetType})`,
      },
      {
        userId: user.uid,
        type: "ORDER_COMMISSION",
        amount: order.commissionAmount,
        balanceBefore: balAfterPrincipal,
        balanceAfter: balAfterCommission,
        refId: order.orderNo,
        note: `Fixed ${order.commissionPercent}% commission bonus credited`,
      },
    ]);

    invalidateUserCaches(user.uid);
    return { ok: true, alreadyVerified: false };
  });
}

export async function rejectOrderAtomic(params: {
  orderNo: string;
  reason?: string;
  gatewayOrderId?: string;
}): Promise<{ ok: boolean }> {
  const initialOrder = await OrderModel.findOne({ orderNo: params.orderNo });
  if (!initialOrder) return { ok: false };

  return withUserLock(initialOrder.userId, async () => {
    const order = await OrderModel.findOne({ orderNo: params.orderNo });
    if (!order || order.status === "VERIFIED" || order.status === "REJECTED") {
      return { ok: false };
    }
    order.status = "REJECTED";
    order.rejectionReason = params.reason || "Payment failed or closed by gateway";
    order.rejectedAt = new Date();
    if (params.gatewayOrderId && !order.gatewayOrderId) {
      order.gatewayOrderId = params.gatewayOrderId.trim();
    }
    await order.save();
    invalidateUserCaches(order.userId);
    return { ok: true };
  });
}

export async function settleWithdrawalPaidAtomic(params: {
  withdrawNo: string;
  bankUtr: string;
}): Promise<{ ok: boolean; error?: string }> {
  const initial = await WithdrawalModel.findOne({ withdrawNo: params.withdrawNo });
  if (!initial) return { ok: false, error: "Withdrawal not found" };

  return withUserLock(initial.userId, async () => {
    const wd = await WithdrawalModel.findOne({ withdrawNo: params.withdrawNo });
    if (!wd) return { ok: false, error: "Withdrawal not found" };
    if (wd.status === "PAID") return { ok: true };
    if (wd.status === "REJECTED") return { ok: false, error: "Already rejected" };

    const user = await UserModel.findOne({ uid: wd.userId });
    if (!user) return { ok: false, error: "User not found" };

    user.lockedBalance = Math.max(0, round2(user.lockedBalance - wd.amount));
    user.totalWithdrawn = round2(user.totalWithdrawn + wd.amount);
    await user.save();

    wd.status = "PAID";
    wd.bankUtr = params.bankUtr.trim();
    wd.settledAt = new Date();
    await wd.save();

    await LedgerModel.create({
      userId: user.uid,
      type: "WITHDRAW_PAID",
      amount: -wd.amount,
      balanceBefore: user.walletBalance,
      balanceAfter: user.walletBalance,
      refId: wd.withdrawNo,
      note: `Bank withdrawal paid (UTR ${wd.bankUtr})`,
    });

    invalidateUserCaches(user.uid);

    // Fire-and-forget masked PNG payout proof post to official @Zenkopays channel (once per withdrawal)
    if (!wd.proofPostedAt) {
      void postWithdrawalProofToChannel({
        withdrawNo: wd.withdrawNo,
        amount: wd.amount,
        accountHolder: wd.bankSnapshot.accountHolder,
        bankName: wd.bankSnapshot.bankName,
        accountNumber: wd.bankSnapshot.accountNumberFull,
        ifscCode: wd.bankSnapshot.ifscCode,
        bankUtr: wd.bankUtr || "",
        settledAt: wd.settledAt ?? new Date(),
      })
        .then((posted) => {
          if (posted) {
            return WithdrawalModel.updateOne(
              { _id: wd._id, proofPostedAt: null },
              {
                $set: {
                  proofPostedAt: new Date(),
                  proofChannelMsgId: posted.messageId,
                },
              }
            );
          }
          return null;
        })
        .catch(() => {});
    }

    return { ok: true };
  });
}

export async function refundRejectedWithdrawalAtomic(params: {
  withdrawNo: string;
  reason: string;
}): Promise<{ ok: boolean; error?: string }> {
  const initial = await WithdrawalModel.findOne({ withdrawNo: params.withdrawNo });
  if (!initial) return { ok: false, error: "Withdrawal not found" };

  return withUserLock(initial.userId, async () => {
    const wd = await WithdrawalModel.findOne({ withdrawNo: params.withdrawNo });
    if (!wd) return { ok: false, error: "Withdrawal not found" };
    if (wd.status === "REJECTED") return { ok: true };
    if (wd.status === "PAID") return { ok: false, error: "Already paid" };

    const user = await UserModel.findOne({ uid: wd.userId });
    if (!user) return { ok: false, error: "User not found" };

    const balBefore = user.walletBalance;
    const balAfter = round2(balBefore + wd.amount);
    user.walletBalance = balAfter;
    user.lockedBalance = Math.max(0, round2(user.lockedBalance - wd.amount));
    await user.save();

    wd.status = "REJECTED";
    wd.failureReason = params.reason.trim() || "Rejected by Admin";
    wd.settledAt = new Date();
    await wd.save();

    await LedgerModel.create({
      userId: user.uid,
      type: "WITHDRAW_REFUND",
      amount: wd.amount,
      balanceBefore: balBefore,
      balanceAfter: balAfter,
      refId: wd.withdrawNo,
      note: `Withdrawal rejected & refunded: ${wd.failureReason}`,
    });

    invalidateUserCaches(user.uid);
    return { ok: true };
  });
}

let orderExpiryTimer: NodeJS.Timeout | null = null;

/**
 * Automatically rejects unpaid PENDING orders older than ORDER_EXPIRE_MINUTES (30 min)
 * so users never stay stuck behind the maxPendingOrders cap.
 * For stale VERIFYING orders, checks gateway status first before marking timed out.
 */
export async function expireStalePendingOrders(
  userId?: string,
  expireMinutes = env.gateway.orderExpireMinutes
): Promise<number> {
  const cutoff = new Date(Date.now() - expireMinutes * 60_000);
  const pendingFilter: Record<string, unknown> = {
    status: "PENDING",
    createdAt: { $lte: cutoff },
  };
  if (userId) pendingFilter.userId = userId;

  const stalePendingUsers = userId
    ? []
    : await OrderModel.distinct("userId", pendingFilter);

  const pendingRes = await OrderModel.updateMany(pendingFilter, {
    $set: {
      status: "REJECTED",
      rejectionReason: `Order expired after ${expireMinutes} minutes without payment.`,
      rejectedAt: new Date(),
    },
  });

  let changed = pendingRes.modifiedCount ?? 0;

  if (userId && changed > 0) {
    invalidateUserCaches(userId);
  } else {
    for (const uid of stalePendingUsers) {
      if (typeof uid === "string" && uid) invalidateUserCaches(uid);
    }
  }

  // Also check stale VERIFYING orders older than expireMinutes
  const verifyingFilter: Record<string, unknown> = {
    status: "VERIFYING",
    createdAt: { $lte: cutoff },
  };
  if (userId) verifyingFilter.userId = userId;

  const staleVerifying = await OrderModel.find(verifyingFilter)
    .sort({ createdAt: 1 })
    .limit(25)
    .lean();

  for (const ord of staleVerifying) {
    if (isMerchantGatewayConfigured()) {
      try {
        const q = await queryGatewayPayIn(ord.orderNo);
        if (q.orderState === "1" && q.verifiedSign) {
          await verifyAndCreditOrderAtomic({
            orderNo: ord.orderNo,
            utr: q.businessNo,
            actualPaidAmount: q.amount,
            gatewayOrderId: q.businessNo,
            gatewayFee: q.totalFee,
          });
          changed++;
          continue;
        }
      } catch {
        // Proceed to timeout rejection below
      }
    }
    const rejected = await rejectOrderAtomic({
      orderNo: ord.orderNo,
      reason: `Payment verification timed out after ${expireMinutes} minutes.`,
    });
    if (rejected.ok) changed++;
  }

  return changed;
}

export function startOrderExpiryScheduler(): void {
  if (orderExpiryTimer) return;
  orderExpiryTimer = setInterval(() => {
    void expireStalePendingOrders().catch(() => {});
  }, 5 * 60_000);
  orderExpiryTimer.unref();
}

export function stopOrderExpiryScheduler(): void {
  if (orderExpiryTimer) {
    clearInterval(orderExpiryTimer);
    orderExpiryTimer = null;
  }
}

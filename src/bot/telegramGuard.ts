import mongoose from "mongoose";
import { env } from "../config/env";
import { TelegramBotUserModel } from "../models/TelegramAnalytics";

export interface SpamEvaluation {
  decision: "allow" | "cooldown_drop" | "warn" | "block_now" | "blocked_silent";
  strikes: number;
  warningLimit: number;
  blockedUntil?: Date;
}

interface UserSpamTracker {
  hits: number[];
  strikes: number;
  lastWarnAt: number;
  lastHeavyActionAt: number;
  lastHitAt: number;
}

interface NewBotUserEntry {
  telegramUserId: number;
  username: string;
  firstName: string;
  firstSeenAt: Date;
}

const WARNING_LIMIT = 3;
const MAX_RAM_TRACKERS = 20_000;
const MAX_RAM_PENDING_USERS = 5_000;

const spamTrackers = new Map<number, UserSpamTracker>();
const blockedUsersCache = new Map<number, { blockedUntilMs: number; reason: string }>();

// Tracks unique Telegram user IDs already known in DB or queued in RAM (prevents duplicate counting)
const knownBotUserIds = new Set<number>();
let pendingNewBotUsers = new Map<number, NewBotUserEntry>();
let flushTimer: NodeJS.Timeout | null = null;
let flushInFlight: Promise<boolean> | null = null;

export function formatIstDateTime(date: Date): string {
  const ist = new Date(date.getTime() + 5.5 * 3600_000);
  return `${ist.toISOString().replace("T", " ").slice(0, 16)} IST`;
}

function pruneSpamTrackers(now: number): void {
  if (spamTrackers.size <= MAX_RAM_TRACKERS) return;
  for (const [uid, t] of spamTrackers) {
    if (now - t.lastHitAt > 10 * 60_000) {
      spamTrackers.delete(uid);
    }
  }
}

export function evaluateTelegramSpam(params: {
  userId: number;
  isHeavyAction: boolean;
  isAdmin?: boolean;
  nowMs?: number;
}): SpamEvaluation {
  const now = params.nowMs ?? Date.now();
  if (params.isAdmin) {
    return { decision: "allow", strikes: 0, warningLimit: WARNING_LIMIT };
  }

  // 1) Active 24h block check in RAM (O(1), zero DB hits)
  const blocked = blockedUsersCache.get(params.userId);
  if (blocked) {
    if (blocked.blockedUntilMs > now) {
      return {
        decision: "blocked_silent",
        strikes: WARNING_LIMIT,
        warningLimit: WARNING_LIMIT,
        blockedUntil: new Date(blocked.blockedUntilMs),
      };
    }
    blockedUsersCache.delete(params.userId);
  }

  pruneSpamTrackers(now);

  let tracker = spamTrackers.get(params.userId);
  if (!tracker) {
    tracker = {
      hits: [],
      strikes: 0,
      lastWarnAt: 0,
      lastHeavyActionAt: 0,
      lastHitAt: now,
    };
    spamTrackers.set(params.userId, tracker);
  }

  if (now - tracker.lastHitAt > 10 * 60_000) {
    tracker.strikes = 0;
  }
  tracker.lastHitAt = now;
  tracker.hits.push(now);

  while (tracker.hits.length > 0 && tracker.hits[0] < now - 60_000) {
    tracker.hits.shift();
  }

  const hits60s = tracker.hits.length;
  let hits12s = 0;
  for (let i = tracker.hits.length - 1; i >= 0; i--) {
    if (tracker.hits[i] >= now - 12_000) hits12s++;
    else break;
  }

  const severeFlood = hits12s >= 12 || hits60s >= 20;
  const spamBurst = hits12s >= 5 || hits60s >= 9;

  if (severeFlood || (spamBurst && tracker.strikes + 1 >= WARNING_LIMIT)) {
    const blockHours = env.telegram.spamBlockHours;
    const blockedUntilMs = now + blockHours * 3600_000;
    const reason = severeFlood
      ? `Severe bot flood (${hits12s}/12s, ${hits60s}/60s)`
      : `Repeated spamming after ${tracker.strikes} warnings`;

    blockedUsersCache.set(params.userId, { blockedUntilMs, reason });
    spamTrackers.delete(params.userId);

    persistBlockStatus(params.userId, new Date(blockedUntilMs), reason);

    return {
      decision: "block_now",
      strikes: WARNING_LIMIT,
      warningLimit: WARNING_LIMIT,
      blockedUntil: new Date(blockedUntilMs),
    };
  }

  if (spamBurst) {
    if (now - tracker.lastWarnAt < 6_000) {
      return {
        decision: "cooldown_drop",
        strikes: tracker.strikes,
        warningLimit: WARNING_LIMIT,
      };
    }
    tracker.strikes += 1;
    tracker.lastWarnAt = now;
    return {
      decision: "warn",
      strikes: tracker.strikes,
      warningLimit: WARNING_LIMIT,
    };
  }

  if (params.isHeavyAction && now - tracker.lastHeavyActionAt < 2_500) {
    return {
      decision: "cooldown_drop",
      strikes: tracker.strikes,
      warningLimit: WARNING_LIMIT,
    };
  }
  if (params.isHeavyAction) {
    tracker.lastHeavyActionAt = now;
  }

  return {
    decision: "allow",
    strikes: tracker.strikes,
    warningLimit: WARNING_LIMIT,
  };
}

function persistBlockStatus(
  telegramUserId: number,
  blockedUntil: Date,
  blockReason: string
): void {
  knownBotUserIds.add(telegramUserId);
  if (mongoose.connection.readyState !== 1) return;
  void TelegramBotUserModel.findOneAndUpdate(
    { telegramUserId },
    {
      $set: {
        blockedUntil,
        blockReason,
        lastSeenAt: new Date(),
      },
      $setOnInsert: { firstSeenAt: new Date() },
    },
    { upsert: true }
  ).catch(() => {});
}

export async function unblockTelegramUser(telegramUserId: number): Promise<boolean> {
  const wasCached = blockedUsersCache.delete(telegramUserId);
  spamTrackers.delete(telegramUserId);

  if (mongoose.connection.readyState === 1) {
    const res = await TelegramBotUserModel.findOneAndUpdate(
      { telegramUserId },
      { $set: { blockedUntil: null, blockReason: "" } },
      { new: true }
    );
    return Boolean(wasCached || res);
  }
  return wasCached;
}

export async function syncBotGuardFromDb(): Promise<number> {
  if (mongoose.connection.readyState !== 1) return 0;
  const now = new Date();

  const [activeBlocks, existingIds] = await Promise.all([
    TelegramBotUserModel.find({ blockedUntil: { $gt: now } })
      .select("telegramUserId blockedUntil blockReason")
      .lean(),
    TelegramBotUserModel.find({}).select("telegramUserId").lean(),
  ]);

  for (const row of existingIds) {
    knownBotUserIds.add(row.telegramUserId);
    pendingNewBotUsers.delete(row.telegramUserId);
  }

  for (const row of activeBlocks) {
    if (row.blockedUntil) {
      blockedUsersCache.set(row.telegramUserId, {
        blockedUntilMs: new Date(row.blockedUntil).getTime(),
        reason: row.blockReason || "Spam block",
      });
    }
  }
  return activeBlocks.length;
}

/**
 * Registers a unique Telegram Bot user ONCE when they start the bot.
 * Repeat /start or Download taps from the same Telegram account are NOT double-counted.
 * Queued in RAM and flushed in bulk to MongoDB every TG_ANALYTICS_FLUSH_MINUTES (20 min).
 */
export function registerUniqueBotUser(params: {
  userId: number;
  username?: string;
  firstName?: string;
}): boolean {
  if (knownBotUserIds.has(params.userId) || pendingNewBotUsers.has(params.userId)) {
    return false;
  }

  knownBotUserIds.add(params.userId);
  pendingNewBotUsers.set(params.userId, {
    telegramUserId: params.userId,
    username: params.username || "",
    firstName: params.firstName || "",
    firstSeenAt: new Date(),
  });

  if (pendingNewBotUsers.size >= MAX_RAM_PENDING_USERS) {
    void flushBotUsersToDb();
  }
  return true;
}

export async function flushBotUsersToDb(): Promise<boolean> {
  if (flushInFlight) return flushInFlight;
  if (pendingNewBotUsers.size === 0) return true;
  if (mongoose.connection.readyState !== 1) return false;

  const snap = pendingNewBotUsers;
  pendingNewBotUsers = new Map<number, NewBotUserEntry>();

  const work = (async () => {
    try {
      const ops = Array.from(snap.values()).map((u) => ({
        updateOne: {
          filter: { telegramUserId: u.telegramUserId },
          update: {
            $setOnInsert: {
              telegramUserId: u.telegramUserId,
              username: u.username,
              firstName: u.firstName,
              firstSeenAt: u.firstSeenAt,
              lastSeenAt: u.firstSeenAt,
            },
          },
          upsert: true,
        },
      }));

      if (ops.length > 0) {
        await TelegramBotUserModel.bulkWrite(ops, { ordered: false });
      }
      return true;
    } catch (err) {
      console.error(
        "[Zenko TelegramBot] User flush error (re-buffered):",
        err instanceof Error ? err.message : err
      );
      for (const [uid, entry] of snap) {
        if (!pendingNewBotUsers.has(uid)) {
          pendingNewBotUsers.set(uid, entry);
        }
      }
      return false;
    } finally {
      flushInFlight = null;
    }
  })();

  flushInFlight = work;
  return work;
}

export function startBotUsersFlushScheduler(): void {
  if (flushTimer) return;
  const intervalMs = env.telegram.analyticsFlushMinutes * 60_000;
  flushTimer = setInterval(() => {
    void flushBotUsersToDb();
  }, intervalMs);
  flushTimer.unref();
}

export function stopBotUsersFlushScheduler(): void {
  if (flushTimer) {
    clearInterval(flushTimer);
    flushTimer = null;
  }
}

export async function getTelegramBotUserStats(): Promise<{
  totalBotUsers: number;
  activeBlockedUsers: number;
}> {
  const now = Date.now();
  let activeBlockedUsers = 0;
  for (const [uid, b] of blockedUsersCache) {
    if (b.blockedUntilMs > now) activeBlockedUsers++;
    else blockedUsersCache.delete(uid);
  }

  let totalBotUsers = knownBotUserIds.size;
  if (mongoose.connection.readyState === 1) {
    const dbCount = await TelegramBotUserModel.countDocuments();
    totalBotUsers = dbCount + pendingNewBotUsers.size;
  }

  return {
    totalBotUsers,
    activeBlockedUsers,
  };
}

export function resetTelegramGuardForTests(): void {
  spamTrackers.clear();
  blockedUsersCache.clear();
  knownBotUserIds.clear();
  pendingNewBotUsers.clear();
}

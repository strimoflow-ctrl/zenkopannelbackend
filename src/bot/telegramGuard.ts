import mongoose from "mongoose";
import { env } from "../config/env";
import {
  TelegramBotDailyStatModel,
  TelegramBotUserModel,
} from "../models/TelegramAnalytics";

export type TelegramActionType =
  | "start"
  | "download_apk"
  | "other"
  | "spam_warning"
  | "blocked_24h";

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

export interface BufferedUserStat {
  telegramUserId: number;
  username: string;
  firstName: string;
  starts: number;
  downloadClicks: number;
  otherActions: number;
  spamWarnings: number;
  blocksCount: number;
  lastAction: string;
  firstSeenAt: Date;
  lastSeenAt: Date;
}

export interface BufferedDailyStat {
  dateKey: string;
  starts: number;
  downloadClicks: number;
  otherActions: number;
  spamWarnings: number;
  blocksCount: number;
}

const WARNING_LIMIT = 3;
const MAX_RAM_TRACKERS = 20_000;
const MAX_RAM_BUFFERED_USERS = 5_000;

const spamTrackers = new Map<number, UserSpamTracker>();
const blockedUsersCache = new Map<number, { blockedUntilMs: number; reason: string }>();

let bufferedUsers = new Map<number, BufferedUserStat>();
let bufferedDaily = new Map<string, BufferedDailyStat>();
let flushTimer: NodeJS.Timeout | null = null;
let flushInFlight: Promise<boolean> | null = null;

export function getIstDateKey(date = new Date()): string {
  const ist = new Date(date.getTime() + 5.5 * 3600_000);
  return ist.toISOString().slice(0, 10);
}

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

  // Reset strikes after 10 minutes of clean behavior
  if (now - tracker.lastHitAt > 10 * 60_000) {
    tracker.strikes = 0;
  }
  tracker.lastHitAt = now;
  tracker.hits.push(now);

  // Keep only last 60s window
  while (tracker.hits.length > 0 && tracker.hits[0] < now - 60_000) {
    tracker.hits.shift();
  }

  const hits60s = tracker.hits.length;
  let hits12s = 0;
  for (let i = tracker.hits.length - 1; i >= 0; i--) {
    if (tracker.hits[i] >= now - 12_000) hits12s++;
    else break;
  }

  // Severe automated flood -> instant 24h block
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

  // Soft throttle duplicate taps on heavy media (/start or Download App) within 2.5s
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
  if (mongoose.connection.readyState !== 1) return;
  void TelegramBotUserModel.findOneAndUpdate(
    { telegramUserId },
    {
      $set: {
        blockedUntil,
        blockReason,
        lastAction: "blocked_24h",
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

export async function syncBotBlocksFromDb(): Promise<number> {
  if (mongoose.connection.readyState !== 1) return 0;
  const now = new Date();
  const active = await TelegramBotUserModel.find({
    blockedUntil: { $gt: now },
  })
    .select("telegramUserId blockedUntil blockReason")
    .lean();

  for (const row of active) {
    if (row.blockedUntil) {
      blockedUsersCache.set(row.telegramUserId, {
        blockedUntilMs: new Date(row.blockedUntil).getTime(),
        reason: row.blockReason || "Spam block",
      });
    }
  }
  return active.length;
}

export function recordTelegramAction(params: {
  userId: number;
  username?: string;
  firstName?: string;
  action: TelegramActionType;
  now?: Date;
}): void {
  const now = params.now ?? new Date();
  const dateKey = getIstDateKey(now);

  let u = bufferedUsers.get(params.userId);
  if (!u) {
    u = {
      telegramUserId: params.userId,
      username: params.username || "",
      firstName: params.firstName || "",
      starts: 0,
      downloadClicks: 0,
      otherActions: 0,
      spamWarnings: 0,
      blocksCount: 0,
      lastAction: params.action,
      firstSeenAt: now,
      lastSeenAt: now,
    };
    bufferedUsers.set(params.userId, u);
  }

  if (params.username) u.username = params.username;
  if (params.firstName) u.firstName = params.firstName;
  u.lastAction = params.action;
  u.lastSeenAt = now;

  let d = bufferedDaily.get(dateKey);
  if (!d) {
    d = {
      dateKey,
      starts: 0,
      downloadClicks: 0,
      otherActions: 0,
      spamWarnings: 0,
      blocksCount: 0,
    };
    bufferedDaily.set(dateKey, d);
  }

  switch (params.action) {
    case "start":
      u.starts += 1;
      d.starts += 1;
      break;
    case "download_apk":
      u.downloadClicks += 1;
      d.downloadClicks += 1;
      break;
    case "spam_warning":
      u.spamWarnings += 1;
      d.spamWarnings += 1;
      break;
    case "blocked_24h":
      u.blocksCount += 1;
      d.blocksCount += 1;
      break;
    default:
      u.otherActions += 1;
      d.otherActions += 1;
      break;
  }

  if (bufferedUsers.size >= MAX_RAM_BUFFERED_USERS) {
    void flushTelegramAnalyticsToDb();
  }
}

function mergeBackSnapshot(
  usersSnap: Map<number, BufferedUserStat>,
  dailySnap: Map<string, BufferedDailyStat>
): void {
  for (const [uid, s] of usersSnap) {
    const cur = bufferedUsers.get(uid);
    if (!cur) {
      bufferedUsers.set(uid, s);
    } else {
      cur.starts += s.starts;
      cur.downloadClicks += s.downloadClicks;
      cur.otherActions += s.otherActions;
      cur.spamWarnings += s.spamWarnings;
      cur.blocksCount += s.blocksCount;
      if (s.lastSeenAt > cur.lastSeenAt) {
        cur.lastSeenAt = s.lastSeenAt;
        cur.lastAction = s.lastAction;
      }
      if (s.firstSeenAt < cur.firstSeenAt) {
        cur.firstSeenAt = s.firstSeenAt;
      }
      if (s.username && !cur.username) cur.username = s.username;
      if (s.firstName && !cur.firstName) cur.firstName = s.firstName;
    }
  }

  for (const [dk, ds] of dailySnap) {
    const cur = bufferedDaily.get(dk);
    if (!cur) {
      bufferedDaily.set(dk, ds);
    } else {
      cur.starts += ds.starts;
      cur.downloadClicks += ds.downloadClicks;
      cur.otherActions += ds.otherActions;
      cur.spamWarnings += ds.spamWarnings;
      cur.blocksCount += ds.blocksCount;
    }
  }
}

/**
 * Atomically flushes buffered Telegram user & daily stats to MongoDB in bulk.
 * Runs every TG_ANALYTICS_FLUSH_MINUTES (default 20 min) + on graceful shutdown.
 */
export async function flushTelegramAnalyticsToDb(): Promise<boolean> {
  if (flushInFlight) return flushInFlight;
  if (bufferedUsers.size === 0 && bufferedDaily.size === 0) return true;
  if (mongoose.connection.readyState !== 1) return false;

  const usersSnap = bufferedUsers;
  const dailySnap = bufferedDaily;
  bufferedUsers = new Map<number, BufferedUserStat>();
  bufferedDaily = new Map<string, BufferedDailyStat>();

  const work = (async () => {
    try {
      const userOps = Array.from(usersSnap.values()).map((u) => ({
        updateOne: {
          filter: { telegramUserId: u.telegramUserId },
          update: {
            $inc: {
              starts: u.starts,
              downloadClicks: u.downloadClicks,
              otherActions: u.otherActions,
              spamWarnings: u.spamWarnings,
              blocksCount: u.blocksCount,
            },
            $set: {
              username: u.username,
              firstName: u.firstName,
              lastAction: u.lastAction,
              lastSeenAt: u.lastSeenAt,
            },
            $setOnInsert: {
              firstSeenAt: u.firstSeenAt,
            },
          },
          upsert: true,
        },
      }));

      const dailyOps = Array.from(dailySnap.values()).map((d) => ({
        updateOne: {
          filter: { dateKey: d.dateKey },
          update: {
            $inc: {
              starts: d.starts,
              downloadClicks: d.downloadClicks,
              otherActions: d.otherActions,
              spamWarnings: d.spamWarnings,
              blocksCount: d.blocksCount,
              flushesCount: 1,
            },
            $set: { lastFlushedAt: new Date() },
          },
          upsert: true,
        },
      }));

      if (userOps.length > 0) {
        await TelegramBotUserModel.bulkWrite(userOps, { ordered: false });
      }
      if (dailyOps.length > 0) {
        await TelegramBotDailyStatModel.bulkWrite(dailyOps, { ordered: false });
      }
      return true;
    } catch (err) {
      console.error(
        "[Zenko TelegramBot] Analytics flush error (re-buffered):",
        err instanceof Error ? err.message : err
      );
      mergeBackSnapshot(usersSnap, dailySnap);
      return false;
    } finally {
      flushInFlight = null;
    }
  })();

  flushInFlight = work;
  return work;
}

export function startAnalyticsFlushScheduler(): void {
  if (flushTimer) return;
  const intervalMs = env.telegram.analyticsFlushMinutes * 60_000;
  flushTimer = setInterval(() => {
    void flushTelegramAnalyticsToDb();
  }, intervalMs);
  flushTimer.unref();
}

export function stopAnalyticsFlushScheduler(): void {
  if (flushTimer) {
    clearInterval(flushTimer);
    flushTimer = null;
  }
}

export function getTelegramGuardSummary(): {
  pendingUsers: number;
  pendingStartsToday: number;
  pendingDownloadsToday: number;
  activeBlockedUsers: number;
} {
  const now = Date.now();
  let activeBlocked = 0;
  for (const [uid, b] of blockedUsersCache) {
    if (b.blockedUntilMs > now) activeBlocked++;
    else blockedUsersCache.delete(uid);
  }
  const today = getIstDateKey();
  const todayBuf = bufferedDaily.get(today);
  return {
    pendingUsers: bufferedUsers.size,
    pendingStartsToday: todayBuf?.starts ?? 0,
    pendingDownloadsToday: todayBuf?.downloadClicks ?? 0,
    activeBlockedUsers: activeBlocked,
  };
}

export function resetTelegramGuardForTests(): void {
  spamTrackers.clear();
  blockedUsersCache.clear();
  bufferedUsers.clear();
  bufferedDaily.clear();
}

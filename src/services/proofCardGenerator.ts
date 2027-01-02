import fs from "node:fs";
import path from "node:path";
import { Resvg } from "@resvg/resvg-js";
import { env } from "../config/env";

export interface PayoutProofCardInput {
  withdrawNo: string;
  amount: number;
  accountHolder: string;
  bankName: string;
  accountNumber: string;
  ifscCode: string;
  bankUtr: string;
  settledAt?: Date;
}

function escapeXml(raw: string): string {
  return String(raw)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Masks beneficiary name for public Telegram channel privacy.
 * e.g. "RAHUL SHARMA" -> "Ra*** Sh***a", "AARAV" -> "Aa***v"
 */
export function maskHolderName(rawName: string): string {
  const words = String(rawName || "Zenko User")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (words.length === 0) return "Ze*** Us***r";

  return words
    .map((w, idx) => {
      const lower = w.toLowerCase();
      const cap = lower.charAt(0).toUpperCase() + lower.slice(1);
      if (cap.length <= 2) return `${cap[0] || "*"}*`;
      if (cap.length <= 4) return `${cap.slice(0, 2)}${"*".repeat(cap.length - 2)}`;
      if (idx === words.length - 1) {
        return `${cap.slice(0, 2)}***${cap.slice(-1)}`;
      }
      return `${cap.slice(0, 2)}***`;
    })
    .join(" ");
}

/**
 * Masks bank account number leaving only last 4 digits visible.
 * e.g. "50100234567890" -> "XXXXXX7890"
 */
export function maskAccountForProof(rawAccount: string): string {
  const clean = String(rawAccount || "").replace(/\s+/g, "");
  if (!clean) return "XXXX XXXX";
  const last4 = clean.slice(-4);
  return `XXXXXX${last4}`;
}

/**
 * Masks IFSC keeping bank prefix + last 3 chars.
 * e.g. "HDFC0001234" -> "HDFCXXXX234"
 */
export function maskIfscForProof(rawIfsc: string): string {
  const clean = String(rawIfsc || "").trim().toUpperCase();
  if (clean.length <= 5) return clean ? `${clean.slice(0, 2)}XXX` : "XXXX";
  return `${clean.slice(0, 4)}XXXX${clean.slice(-3)}`;
}

/**
 * Masks UTR keeping prefix + suffix for authenticity without full leak.
 * e.g. "636319847210" -> "6363XXXX7210"
 */
export function maskUtrForProof(rawUtr: string): string {
  const clean = String(rawUtr || "").trim();
  if (clean.length <= 6) return clean ? `${clean.slice(0, 2)}XXXX` : "VERIFIED";
  return `${clean.slice(0, 4)}XXXX${clean.slice(-4)}`;
}

/**
 * Masks phone number showing only first 2 and last 2 digits.
 * e.g. "9876543210" -> "98XXXXXX10"
 */
export function maskPhoneNumber(rawPhone: string): string {
  const digits = String(rawPhone || "").replace(/\D/g, "");
  if (digits.length < 6) return "9XXXXXXXXX";
  return `${digits.slice(0, 2)}${"X".repeat(digits.length - 4)}${digits.slice(-2)}`;
}

export interface BuyProofPostInput {
  orderNo: string;
  buyerName: string;
  buyerPhone: string;
  payAmount: number;
  commissionAmount: number;
  totalWalletCredit: number;
  utr: string;
  verifiedAt?: Date;
}

export function buildBuyProofCaption(input: BuyProofPostInput): string {
  const safeName = String(input.buyerName || "Zenko Buyer").trim();
  const maskedPhone = maskPhoneNumber(input.buyerPhone);
  const maskedUtr = maskUtrForProof(input.utr);
  const paidStr = `₹${formatInrWithCommas(input.payAmount)}`;
  const commStr = `+₹${formatInrWithCommas(input.commissionAmount)}`;
  const creditStr = `₹${formatInrWithCommas(input.totalWalletCredit)}`;
  const timeStr = formatIstProofTimestamp(input.verifiedAt ?? new Date());

  return [
    "✅ *Buy Order Credited Successfully!*",
    "",
    `👤 *Buyer Name:* ${safeName}`,
    `📱 *Phone:* ${maskedPhone}`,
    `💵 *Order Amount:* ${paidStr}`,
    `🎁 *Commission (${env.rates.fixedCommissionPercent}%):* ${commStr}`,
    `💰 *Wallet Credited:* ${creditStr}`,
    `🧾 *UTR:* \`${maskedUtr}\``,
    `🆔 *Order ID:* \`${input.orderNo}\``,
    `🕒 *Time:* ${timeStr}`,
    "",
    "⚡ _Verified Payment Proof on Zenko_",
  ].join("\n");
}

export function formatInrWithCommas(amount: number): string {
  return new Intl.NumberFormat("en-IN", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(amount);
}

export function formatIstProofTimestamp(date = new Date()): string {
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];
  const ist = new Date(date.getTime() + 5.5 * 3600_000);
  const dd = String(ist.getUTCDate()).padStart(2, "0");
  const mmm = months[ist.getUTCMonth()];
  const yyyy = ist.getUTCFullYear();
  let hh = ist.getUTCHours();
  const min = String(ist.getUTCMinutes()).padStart(2, "0");
  const ampm = hh >= 12 ? "PM" : "AM";
  hh = hh % 12 || 12;
  return `${dd} ${mmm} ${yyyy}, ${hh}:${min} ${ampm} IST`;
}

function resolveBundledFontFiles(): string[] {
  const candidates = [
    path.resolve(__dirname, "../../assets/fonts"),
    path.resolve(process.cwd(), "assets/fonts"),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(dir)) {
      const files = fs
        .readdirSync(dir)
        .filter((f) => f.toLowerCase().endsWith(".ttf"))
        .map((f) => path.join(dir, f));
      if (files.length > 0) return files;
    }
  }
  return [];
}

function buildDetailRowSvg(params: {
  y: number;
  label: string;
  value: string;
  valueColor?: string;
  showDivider?: boolean;
}): string {
  const { y, label, value, valueColor = "#F8FAFC", showDivider = true } = params;
  return `
    <text x="112" y="${y}" font-family="Roboto" font-weight="500" font-size="25" fill="#94A3B8">${escapeXml(label)}</text>
    <text x="968" y="${y}" text-anchor="end" font-family="Roboto" font-weight="700" font-size="27" fill="${valueColor}">${escapeXml(value)}</text>
    ${
      showDivider
        ? `<line x1="112" y1="${y + 28}" x2="968" y2="${y + 28}" stroke="#1E293B" stroke-width="1.5" />`
        : ""
    }
  `;
}

export function buildWithdrawalProofSvg(input: PayoutProofCardInput): string {
  const maskedName = maskHolderName(input.accountHolder);
  const maskedAcc = maskAccountForProof(input.accountNumber);
  const maskedIfsc = maskIfscForProof(input.ifscCode);
  const maskedUtr = maskUtrForProof(input.bankUtr);
  const formattedAmt = `₹${formatInrWithCommas(input.amount)}`;
  const settledStr = formatIstProofTimestamp(input.settledAt ?? new Date());
  const bankLine = `${input.bankName.trim()}  •  ${maskedAcc}`;
  const botTag = `@${env.telegram.botUsername}`;

  const rows = [
    buildDetailRowSvg({ y: 586, label: "Beneficiary", value: maskedName }),
    buildDetailRowSvg({ y: 666, label: "Bank Account", value: bankLine }),
    buildDetailRowSvg({ y: 746, label: "IFSC Code", value: maskedIfsc }),
    buildDetailRowSvg({
      y: 826,
      label: "Bank UTR / Ref",
      value: maskedUtr,
      valueColor: "#34D399",
    }),
    buildDetailRowSvg({ y: 906, label: "Payout ID", value: input.withdrawNo }),
    buildDetailRowSvg({
      y: 986,
      label: "Settled At",
      value: settledStr,
      showDivider: false,
    }),
  ].join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg width="1080" height="1220" viewBox="0 0 1080 1220" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="bgGrad" x1="0" y1="0" x2="1080" y2="1220" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#070A11"/>
      <stop offset="55%" stop-color="#0C1322"/>
      <stop offset="100%" stop-color="#080C14"/>
    </linearGradient>
    <radialGradient id="emeraldGlow" cx="0" cy="0" r="1" gradientUnits="userSpaceOnUse" gradientTransform="translate(860 150) rotate(90) scale(420 420)">
      <stop offset="0%" stop-color="#10B981" stop-opacity="0.24"/>
      <stop offset="100%" stop-color="#10B981" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="goldGlow" cx="0" cy="0" r="1" gradientUnits="userSpaceOnUse" gradientTransform="translate(170 1050) rotate(90) scale(420 420)">
      <stop offset="0%" stop-color="#E5B84B" stop-opacity="0.18"/>
      <stop offset="100%" stop-color="#E5B84B" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="goldBadge" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#F6D776"/>
      <stop offset="100%" stop-color="#C6922C"/>
    </linearGradient>
    <linearGradient id="heroCardGrad" x1="64" y1="176" x2="1016" y2="500" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#121C2E"/>
      <stop offset="100%" stop-color="#0B111E"/>
    </linearGradient>
    <linearGradient id="borderGold" x1="64" y1="176" x2="1016" y2="500" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#10B981" stop-opacity="0.55"/>
      <stop offset="50%" stop-color="#D4AF37" stop-opacity="0.4"/>
      <stop offset="100%" stop-color="#10B981" stop-opacity="0.25"/>
    </linearGradient>
    <linearGradient id="emeraldCircle" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#34D399"/>
      <stop offset="100%" stop-color="#059669"/>
    </linearGradient>
  </defs>

  <!-- Canvas & Ambient Glow -->
  <rect width="1080" height="1220" fill="url(#bgGrad)"/>
  <rect width="1080" height="1220" fill="url(#emeraldGlow)"/>
  <rect width="1080" height="1220" fill="url(#goldGlow)"/>

  <!-- Subtle architectural grid lines -->
  <g stroke="#1E293B" stroke-opacity="0.25" stroke-width="1">
    <line x1="0" y1="148" x2="1080" y2="148"/>
    <line x1="0" y1="1082" x2="1080" y2="1082"/>
    <line x1="64" y1="0" x2="64" y2="1220"/>
    <line x1="1016" y1="0" x2="1016" y2="1220"/>
  </g>

  <!-- Top Brand Header -->
  <g transform="translate(64, 54)">
    <rect x="0" y="0" width="66" height="66" rx="18" fill="url(#goldBadge)"/>
    <text x="33" y="45" text-anchor="middle" font-family="Roboto" font-weight="900" font-size="38" fill="#070A11">Z</text>
    <text x="86" y="30" font-family="Roboto" font-weight="900" font-size="32" letter-spacing="-0.5" fill="#F8FAFC">Zenko</text>
    <text x="86" y="57" font-family="Roboto" font-weight="700" font-size="16" letter-spacing="2" fill="#E5B84B">AUTOMATED PAYOUT PROOF</text>
  </g>

  <!-- Verified Live Pill Top Right -->
  <g transform="translate(772, 62)">
    <rect x="0" y="0" width="244" height="50" rx="25" fill="#064E3B" fill-opacity="0.45" stroke="#10B981" stroke-opacity="0.7" stroke-width="1.5"/>
    <circle cx="30" cy="25" r="7" fill="#34D399"/>
    <text x="50" y="33" font-family="Roboto" font-weight="700" font-size="20" letter-spacing="0.8" fill="#6EE7B7">PAID &amp; VERIFIED</text>
  </g>

  <!-- Hero Payout Card -->
  <rect x="64" y="176" width="952" height="316" rx="30" fill="url(#heroCardGrad)" stroke="url(#borderGold)" stroke-width="2"/>

  <!-- Success Checkmark Icon -->
  <circle cx="540" cy="242" r="44" fill="#10B981" fill-opacity="0.14"/>
  <circle cx="540" cy="242" r="32" fill="url(#emeraldCircle)"/>
  <path d="M526 242 L536 252 L556 232" stroke="#06281E" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>

  <text x="540" y="314" text-anchor="middle" font-family="Roboto" font-weight="700" font-size="21" letter-spacing="2.4" fill="#34D399">WITHDRAWAL SUCCESSFUL</text>
  <text x="540" y="402" text-anchor="middle" font-family="Roboto" font-weight="900" font-size="78" fill="#FFFFFF">${escapeXml(formattedAmt)}</text>

  <!-- Instant Bank Tag -->
  <rect x="330" y="426" width="420" height="40" rx="20" fill="#1E293B" fill-opacity="0.75" stroke="#334155" stroke-width="1"/>
  <text x="540" y="453" text-anchor="middle" font-family="Roboto" font-weight="500" font-size="20" fill="#CBD5E1">Transferred to Bank via IMPS / NEFT</text>

  <!-- Details Glass Card -->
  <rect x="64" y="520" width="952" height="516" rx="28" fill="#0E1523" stroke="#1E293B" stroke-width="2"/>
  ${rows}

  <!-- Bottom Verification Footer -->
  <g transform="translate(64, 1112)">
    <rect x="0" y="0" width="952" height="68" rx="18" fill="#0F172A" stroke="#1E293B" stroke-width="1.5"/>
    <circle cx="36" cy="34" r="14" fill="#10B981" fill-opacity="0.2"/>
    <path d="M30 34 L34 38 L42 30" stroke="#34D399" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
    <text x="64" y="42" font-family="Roboto" font-weight="500" font-size="22" fill="#94A3B8">100% Real Payout Settlement Proof</text>
    <text x="920" y="42" text-anchor="end" font-family="Roboto" font-weight="700" font-size="23" fill="#E5B84B">${escapeXml(botTag)}</text>
  </g>
</svg>`;
}

export function renderWithdrawalProofPng(input: PayoutProofCardInput): Buffer {
  const svg = buildWithdrawalProofSvg(input);
  const fontFiles = resolveBundledFontFiles();

  const resvg = new Resvg(svg, {
    fitTo: { mode: "width", value: 1080 },
    font: {
      fontFiles,
      loadSystemFonts: fontFiles.length === 0,
      defaultFontFamily: "Roboto",
    },
  });

  const rendered = resvg.render();
  return rendered.asPng();
}

export function buildWithdrawalProofCaption(input: PayoutProofCardInput): string {
  const maskedName = maskHolderName(input.accountHolder);
  const maskedAcc = maskAccountForProof(input.accountNumber);
  const maskedUtr = maskUtrForProof(input.bankUtr);
  const formattedAmt = `₹${formatInrWithCommas(input.amount)}`;
  const settledStr = formatIstProofTimestamp(input.settledAt ?? new Date());

  return [
    "✅ *Withdrawal Paid Successfully!*",
    "",
    `💰 *Amount:* ${formattedAmt}`,
    `👤 *User:* ${maskedName}`,
    `🏦 *Bank:* ${input.bankName.trim()} (${maskedAcc})`,
    `🧾 *UTR:* \`${maskedUtr}\``,
    `🆔 *Payout ID:* \`${input.withdrawNo}\``,
    `🕒 *Time:* ${settledStr}`,
    "",
    "⚡ _Verified by Zenko Automated Payout System_",
  ].join("\n");
}

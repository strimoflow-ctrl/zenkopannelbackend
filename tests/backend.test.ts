import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import express from "express";
import crypto from "node:crypto";
import { createApp } from "../src/server";
import {
  computeClientRequestSignature,
  issuePowChallenge,
  markIpBannedInCache,
  sanitizeNoSqlInput,
  verifyPowSolution,
} from "../src/middleware/security";
import { extractDeviceTelemetry, extractIpSubnet } from "../src/utils/deviceFingerprint";
import {
  buildApkCaption,
  buildStartInlineKeyboard,
  getPendingAdminMode,
  handleTelegramUpdate,
} from "../src/bot/telegramBot";
import {
  evaluateTelegramSpam,
  getTelegramBotUserStats,
  registerUniqueBotUser,
  resetTelegramGuardForTests,
  unblockTelegramUser,
} from "../src/bot/telegramGuard";
import { signR2Request } from "../src/services/r2Storage";
import { TtlCache } from "../src/utils/cache";
import { calculateFixedCommission } from "../src/services/settlementService";
import { computeGatewayHmac } from "../src/routes/gateway";
import {
  extractCashierSpaParams,
  parseCashierPayload,
  parseCounterApiResponse,
  signMerchantParams,
  verifyMerchantCallbackSign,
} from "../src/services/merchantGateway";
import {
  buildBuyProofCaption,
  buildWithdrawalProofCaption,
  maskAccountForProof,
  maskHolderName,
  maskIfscForProof,
  maskPhoneNumber,
  maskUtrForProof,
  renderWithdrawalProofPng,
} from "../src/services/proofCardGenerator";
import {
  canUserPostChannelProof,
  hasValidImageMagicBytes,
  resetChannelProofStateForTests,
} from "../src/services/channelProofService";
import { env } from "../src/config/env";

function requestHttp(
  server: http.Server,
  method: string,
  path: string,
  body?: unknown,
  headers: Record<string, string> = {}
): Promise<{ status: number; body: any; text: string; headers: http.IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      reject(new Error("Invalid server address"));
      return;
    }
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: addr.port,
        path,
        method,
        headers: {
          ...(payload
            ? {
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(payload),
              }
            : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let parsed: any = null;
          try {
            parsed = JSON.parse(text);
          } catch {}
          resolve({ status: res.statusCode || 0, body: parsed, text, headers: res.headers });
        });
      }
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

test("1. Fixed 6% commission calculation accuracy", () => {
  const c1 = calculateFixedCommission(500);
  assert.equal(c1.commissionPercent, 6);
  assert.equal(c1.commissionAmount, 30);
  assert.equal(c1.totalWalletCredit, 530);

  const c2 = calculateFixedCommission(1250);
  assert.equal(c2.commissionAmount, 75);
  assert.equal(c2.totalWalletCredit, 1325);
});

test("2. NoSQL injection ($ operators) & prototype pollution sanitizer", () => {
  const app = express();
  app.use(express.json());
  app.use(sanitizeNoSqlInput);
  app.post("/echo", (req, res) => res.json(req.body));

  const server = http.createServer(app);
  return new Promise<void>((resolve, reject) => {
    server.listen(0, "127.0.0.1", async () => {
      try {
        const res = await requestHttp(server, "POST", "/echo", {
          phone: "9876543210",
          $gt: "",
          nested: { $ne: null, safe: "ok" },
          "bad.key": "drop",
        });
        assert.equal(res.status, 200);
        assert.equal(res.body.phone, "9876543210");
        assert.equal(res.body.$gt, undefined);
        assert.equal(res.body["bad.key"], undefined);
        assert.deepEqual(res.body.nested, { safe: "ok" });
        resolve();
      } catch (e) {
        reject(e);
      } finally {
        server.close();
      }
    });
  });
});

test("3. Zero-permission device telemetry & deterministic SHA-256 fingerprint", () => {
  const mockReq = {
    headers: {
      "x-forwarded-for": "103.21.45.88, 10.0.0.1",
      "x-device-id": "android_ssaid_998877",
      "x-device-model": "SM-S918B",
      "x-device-brand": "Samsung",
      "x-os-version": "Android 14",
      "user-agent": "ZenkoApp/1.0",
    },
    body: {},
    socket: { remoteAddress: "127.0.0.1" },
  } as any;

  const t1 = extractDeviceTelemetry(mockReq);
  const t2 = extractDeviceTelemetry(mockReq);
  assert.equal(t1.clientIp, "103.21.45.88");
  assert.equal(t1.deviceModel, "SM-S918B");
  assert.equal(t1.deviceFingerprint.length, 64);
  assert.equal(t1.deviceFingerprint, t2.deviceFingerprint);
});

test("4. Security headers, rate-limit headers, auth guard, and gateway HMAC check", async () => {
  const app = createApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));

  try {
    // Health endpoint includes security & rate-limit headers
    const health = await requestHttp(server, "GET", "/api/health");
    assert.equal(health.status, 200);
    assert.equal(health.body.fixedCommissionPercent, 6);
    assert.equal(health.headers["x-content-type-options"], "nosniff");

    // Orders public config reflects disabled USDT & limits
    const cfg = await requestHttp(server, "GET", "/api/orders/config");
    assert.equal(cfg.status, 200);
    assert.equal(cfg.body.data.usdtEnabled, false);
    assert.equal(cfg.body.data.maxBanksPerUser, 5);
    assert.equal(cfg.body.data.maxPendingOrders, 5);
    assert.equal(cfg.body.data.maxPendingWithdrawals, 3);

    // Protected route rejects unauthenticated access
    const unauth = await requestHttp(server, "GET", "/api/user/profile");
    assert.equal(unauth.status, 401);

    const unauthPinVerify = await requestHttp(server, "POST", "/api/user/verify-pin", {
      pin: "1234",
    });
    assert.equal(unauthPinVerify.status, 401);

    const unauthProofImg = await requestHttp(
      server,
      "GET",
      "/api/orders/650000000000000000000001/proof-image"
    );
    assert.equal(unauthProofImg.status, 401);

    const publicUploadsBlocked = await requestHttp(
      server,
      "GET",
      "/uploads/proofs/test.jpg"
    );
    assert.notEqual(publicUploadsBlocked.status, 200);

    // Bounded TTL cache eviction & expiry check
    const c = new TtlCache<string>(2, 5000);
    c.set("k1", "v1");
    c.set("k2", "v2");
    c.set("k3", "v3");
    assert.equal(c.get("k1"), undefined);
    assert.equal(c.get("k2"), "v2");
    assert.equal(c.get("k3"), "v3");

    // AWS SigV4 R2 request signing check (bucket & path-style URI)
    if (env.r2.endpoint && env.r2.accessKeyId) {
      const signed = signR2Request({
        method: "PUT",
        key: "proofs/usr_1/test.jpg",
        body: Buffer.from("img"),
        contentType: "image/jpeg",
      });
      assert.ok(signed.url.endsWith(`/${env.r2.bucketName}/proofs/usr_1/test.jpg`));
      assert.ok(signed.headers.Authorization.startsWith("AWS4-HMAC-SHA256 "));
      assert.ok(signed.headers["x-amz-date"].length > 8);
    }

    // Gateway webhook rejects invalid HMAC signature
    const badHook = await requestHttp(
      server,
      "POST",
      "/api/gateway/webhook",
      { orderNo: "ZK-INR-100", status: "SUCCESS", utr: "636312345678" },
      { "x-gateway-signature": "invalid_sig" }
    );
    assert.equal(badHook.status, 401);

    // Valid HMAC passes signature check (does not 401)
    const payload = { orderNo: "", status: "PENDING" };
    const goodSig = computeGatewayHmac(JSON.stringify(payload), env.gatewayWebhookSecret);
    const okHook = await requestHttp(server, "POST", "/api/gateway/webhook", payload, {
      "x-gateway-signature": goodSig,
    });
    assert.equal(okHook.status, 200);
    assert.equal(okHook.text, "ok");

    // Banned IP is immediately blocked with 403 across app APIs
    markIpBannedInCache("203.0.113.99", "Test spam ban", Date.now() + 60000);
    const bannedRes = await requestHttp(server, "GET", "/api/user/profile", undefined, {
      "x-forwarded-for": "203.0.113.99",
    });
    assert.equal(bannedRes.status, 403);

    // Subnet /24 ban blocks ALL rotating IPs in that proxy pool
    assert.equal(extractIpSubnet("203.0.114.45"), "203.0.114.0/24");
    assert.equal(extractIpSubnet("2001:db8:85a3:1::42"), "2001:db8:85a3:1::/64");
    markIpBannedInCache("203.0.114.0/24", "Proxy subnet spam ban", Date.now() + 60000);
    const rotatedIpRes = await requestHttp(server, "GET", "/api/user/profile", undefined, {
      "x-forwarded-for": "203.0.114.199",
    });
    assert.equal(rotatedIpRes.status, 403);

    // Unsigned raw script POST /api/auth/signup is rejected with 403
    const rawScriptSignup = await requestHttp(
      server,
      "POST",
      "/api/auth/signup",
      { name: "Bot", phone: "9876543210", password: "pass" },
      { "x-forwarded-for": "198.51.100.10" }
    );
    assert.equal(rawScriptSignup.status, 403);

    // Properly signed app request passes signature guard (reaches 400 validation, not 403) and blocks replay
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = "test_nonce_1234567890";
    const deviceId = "zk_test_device_01";
    const sig = computeClientRequestSignature({
      method: "POST",
      path: "/api/auth/signup",
      ts,
      nonce,
      deviceId,
    });
    const signedReq = await requestHttp(
      server,
      "POST",
      "/api/auth/signup",
      { name: "A", phone: "123", deviceId },
      {
        "x-forwarded-for": "198.51.100.20",
        "x-device-id": deviceId,
        "x-zenko-ts": ts,
        "x-zenko-nonce": nonce,
        "x-zenko-sig": sig,
      }
    );
    assert.equal(signedReq.status, 400);

    // Replaying the exact same nonce is blocked with 403
    const replayReq = await requestHttp(
      server,
      "POST",
      "/api/auth/signup",
      { name: "A", phone: "123", deviceId },
      {
        "x-forwarded-for": "198.51.100.20",
        "x-device-id": deviceId,
        "x-zenko-ts": ts,
        "x-zenko-nonce": nonce,
        "x-zenko-sig": sig,
      }
    );
    assert.equal(replayReq.status, 403);

    // PoW challenge issuance & single-use solution verification
    const { challenge, difficulty } = issuePowChallenge("198.51.100.30", "198.51.100.0/24");
    assert.ok(challenge.includes("198.51.100.0/24"));
    let solNonce = "";
    for (let i = 0; i < 500000; i++) {
      const candidate = i.toString(16);
      const digest = crypto.createHash("sha256").update(`${challenge}:${candidate}`).digest();
      let ok = true;
      let rem = difficulty;
      for (const b of digest) {
        if (rem <= 0) break;
        if (rem >= 8) {
          if (b !== 0) { ok = false; break; }
          rem -= 8;
        } else {
          if ((b & ((0xff << (8 - rem)) & 0xff)) !== 0) ok = false;
          rem = 0;
        }
      }
      if (ok) {
        solNonce = candidate;
        break;
      }
    }
    assert.ok(solNonce.length > 0);
    assert.equal(
      verifyPowSolution({
        challenge,
        nonce: solNonce,
        ip: "198.51.100.30",
        subnet: "198.51.100.0/24",
      }),
      true
    );
    // Second use of the same solved PoW challenge is rejected
    assert.equal(
      verifyPowSolution({
        challenge,
        nonce: solNonce,
        ip: "198.51.100.30",
        subnet: "198.51.100.0/24",
      }),
      false
    );

    // Telegram Bot 2-button menu (Download App + Proofs only) & clean APK caption + webhook auth checks
    const kb = buildStartInlineKeyboard();
    const allButtons = kb.flat();
    assert.equal(allButtons.length, 2);
    assert.equal(allButtons[0].text, "📲 Download App");
    assert.equal(allButtons[0].callback_data, "zenko:download_apk");
    assert.equal(allButtons[1].text, "✅ Proofs");
    assert.equal(allButtons[1].url, "https://t.me/Zenkopays");

    const caption = buildApkCaption();
    assert.ok(caption.includes("Download this Official Zenko App"));
    assert.equal(caption.includes("Official Channel"), false);
    assert.equal(caption.includes("@Zenkoboss"), false);

    const badTgHook = await requestHttp(
      server,
      "POST",
      "/api/telegram/webhook/wrong-secret",
      { update_id: 1 }
    );
    assert.equal(badTgHook.status, 401);

    const okTgHook = await requestHttp(
      server,
      "POST",
      `/api/telegram/webhook/${env.telegram.webhookSecret}`,
      { update_id: 2 }
    );
    assert.equal(okTgHook.status, 200);
    assert.equal(okTgHook.text, "ok");

    // Unsigned forgot-password request rejected with 403; signed invalid phone rejected with 400
    const rawForgot = await requestHttp(
      server,
      "POST",
      "/api/auth/forgot-password/check",
      { phone: "9876543210" },
      { "x-forwarded-for": "198.51.100.40" }
    );
    assert.equal(rawForgot.status, 403);

    const fTs = String(Math.floor(Date.now() / 1000));
    const fNonce = "forgot_nonce_123456789";
    const fSig = computeClientRequestSignature({
      method: "POST",
      path: "/api/auth/forgot-password/check",
      ts: fTs,
      nonce: fNonce,
      deviceId,
    });
    const signedBadForgot = await requestHttp(
      server,
      "POST",
      "/api/auth/forgot-password/check",
      { phone: "123", deviceId },
      {
        "x-forwarded-for": "198.51.100.41",
        "x-device-id": deviceId,
        "x-zenko-ts": fTs,
        "x-zenko-nonce": fNonce,
        "x-zenko-sig": fSig,
      }
    );
    assert.equal(signedBadForgot.status, 400);

    // Accidental forward without /setapk or /setaudio does NOT arm or overwrite
    await handleTelegramUpdate({
      message: {
        from: { id: 999999 },
        chat: { id: 999999 },
        document: { file_id: "accidental_doc", file_name: "random.apk" },
      },
    });
    assert.equal(getPendingAdminMode(999999), null);

    // HEAD /health, GET /health, HEAD /api/health keep-alive routes
    const headHealth = await requestHttp(server, "HEAD", "/health");
    assert.equal(headHealth.status, 200);
    assert.equal(headHealth.text, "");

    const getHealthRoot = await requestHttp(server, "GET", "/health");
    assert.equal(getHealthRoot.status, 200);
    assert.equal(getHealthRoot.body.success, true);

    const headApiHealth = await requestHttp(server, "HEAD", "/api/health");
    assert.equal(headApiHealth.status, 200);

    // Telegram Bot Anti-Spam -> Warning -> 24h Block -> Unblock & Batched RAM Analytics
    resetTelegramGuardForTests();
    const spammerId = 777001;
    const t0 = 1_700_000_000_000;
    // Normal first tap allowed
    assert.equal(
      evaluateTelegramSpam({ userId: spammerId, isHeavyAction: true, nowMs: t0 }).decision,
      "allow"
    );
    // Double-tap within 2.5s silently dropped
    assert.equal(
      evaluateTelegramSpam({ userId: spammerId, isHeavyAction: true, nowMs: t0 + 500 }).decision,
      "cooldown_drop"
    );
    // Burst >= 5 hits in 12s -> Strike 1 warning ("Don't spam!")
    evaluateTelegramSpam({ userId: spammerId, isHeavyAction: false, nowMs: t0 + 3000 });
    evaluateTelegramSpam({ userId: spammerId, isHeavyAction: false, nowMs: t0 + 3500 });
    const w1 = evaluateTelegramSpam({ userId: spammerId, isHeavyAction: false, nowMs: t0 + 4000 });
    assert.equal(w1.decision, "warn");
    assert.equal(w1.strikes, 1);

    // Burst continues -> 24h auto-block & subsequent packets dropped silently
    let blockedRes: ReturnType<typeof evaluateTelegramSpam> | undefined;
    for (let i = 0; i < 12; i++) {
      const r = evaluateTelegramSpam({
        userId: spammerId,
        isHeavyAction: false,
        nowMs: t0 + 10_500 + i * 200,
      });
      if (r.decision === "block_now") {
        blockedRes = r;
        break;
      }
    }
    assert.ok(blockedRes && blockedRes.decision === "block_now");
    assert.ok(blockedRes.blockedUntil!.getTime() > t0 + 23 * 3600_000);

    const silentDrop = evaluateTelegramSpam({
      userId: spammerId,
      isHeavyAction: true,
      nowMs: t0 + 15_000,
    });
    assert.equal(silentDrop.decision, "blocked_silent");

    // Admin unblock clears block immediately
    await unblockTelegramUser(spammerId);
    assert.equal(
      evaluateTelegramSpam({ userId: spammerId, isHeavyAction: true, nowMs: t0 + 16_000 }).decision,
      "allow"
    );

    // Unique Bot Users tracker: repeat /start from same account counts ONLY once!
    resetTelegramGuardForTests();
    assert.equal(registerUniqueBotUser({ userId: 888001, username: "buyer1" }), true);
    assert.equal(registerUniqueBotUser({ userId: 888001, username: "buyer1" }), false);
    assert.equal(registerUniqueBotUser({ userId: 888001, username: "buyer1" }), false);
    assert.equal(registerUniqueBotUser({ userId: 888002, username: "buyer2" }), true);
    const botUserStats = await getTelegramBotUserStats();
    assert.equal(botUserStats.totalBotUsers, 2);
    resetTelegramGuardForTests();

    // Merchant Gateway MD5 signing (matches Section 1.2 doc vector), dynamic callback verification, & cashier HTML extractor
    const docParams = {
      merchNo: "only",
      orderNo: "123456",
      amount: "100.00",
      currency: "INR",
      emptyField: "",
      nullField: null,
      sign: "ignored",
    };
    const expectedSource = "amount=100.00&currency=INR&merchNo=only&orderNo=123456";
    const expectedMd5 = crypto
      .createHash("md5")
      .update(`${expectedSource}my_test_api_key`, "utf8")
      .digest("hex");
    assert.equal(signMerchantParams(docParams, "my_test_api_key"), expectedMd5);

    const callbackPayload = {
      realAmount: "108.00",
      amount: "108.00",
      totalFee: "4.00",
      businessNo: "9999999",
      orderNo: "ZKINR1234567890",
      merchNo: "only",
      orderState: "1",
      extraDynamicField: "ok",
    } as Record<string, unknown>;
    callbackPayload.sign = signMerchantParams(callbackPayload, "my_test_api_key");
    assert.equal(verifyMerchantCallbackSign(callbackPayload, "my_test_api_key"), true);
    assert.equal(
      verifyMerchantCallbackSign({ ...callbackPayload, realAmount: "999.00" }, "my_test_api_key"),
      false
    );

    // Cashier HTML (like Image 2) extracts exact UPI ID & canonical upi://pay QR
    const sampleCashierHtml = `
      <html><body>
        <div>Amount Payable ₹108.00</div>
        <a href="paytmmp://pay?pa=7848900240@mbkns&amp;pn=Merchant&amp;am=108.00&amp;cu=INR&amp;tn=ZK108">Paytm</a>
        <div>UPI: 7848900240@mbkns</div>
      </body></html>
    `;
    const extracted = parseCashierPayload(sampleCashierHtml, "ZKINR108", 108);
    assert.ok(extracted);
    assert.equal(extracted.upiId, "7848900240@mbkns");
    assert.ok(extracted.qrData.startsWith("upi://pay?"));
    assert.ok(extracted.qrData.includes("pa=7848900240%40mbkns"));

    // Vue SPA cashier (`#/v9?orderNum=...&mchId=...`) + `/checkout/counter` parser
    const spa = extractCashierSpaParams(
      "https://cashier.bule.world/newcashier/#/v9?orderNum=CjYURUFqaHZ4ZUVBbQQAZmNCfExDYA%3D%3D&mchId=S820260629142452000007"
    );
    assert.ok(spa);
    assert.equal(spa.origin, "https://cashier.bule.world");
    assert.equal(spa.platOrderNum, "CjYURUFqaHZ4ZUVBbQQAZmNCfExDYA==");
    assert.equal(spa.mchId, "S820260629142452000007");

    const counterParsed = parseCounterApiResponse(
      {
        code: 0,
        data: {
          upi: "8890973836@superyes",
          upiQrCode:
            "upi://pay?pa=8890973836@superyes&pa=8890973836@superyes&pn=LAKHAN&am=830.00&cu=INR&tn=4BbEF6dSg&tr=4BbEF6dSg",
        },
      },
      "ZKINR830",
      830
    );
    assert.ok(counterParsed);
    assert.equal(counterParsed.upiId, "8890973836@superyes");
    assert.equal(counterParsed.qrData.match(/pa=/g)?.length, 1);
    assert.ok(counterParsed.qrData.includes("tr=4BbEF6dSg"));

    // Unauthenticated sync-status & invalid payin-notify rejected
    const unauthSync = await requestHttp(
      server,
      "POST",
      "/api/orders/650000000000000000000001/sync-status",
      {}
    );
    assert.equal(unauthSync.status, 401);

    const badNotify = await requestHttp(
      server,
      "POST",
      "/api/gateway/payin-notify",
      {
        code: 0,
        data: { orderNo: "ZK1", orderState: "1", sign: "deadbeef" },
      },
      { "x-forwarded-for": "203.0.113.99" } // even a banned IP reaches gateway signature guard, not IP ban
    );
    assert.equal(badNotify.status, 401);
    assert.equal(env.gateway.orderExpireMinutes, 30);

    // Payout proof card masking & PNG renderer checks (no PII leak)
    assert.equal(maskHolderName("RAHUL SHARMA"), "Ra*** Sh***a");
    assert.equal(maskAccountForProof("50100234567890"), "XXXXXX7890");
    assert.equal(maskIfscForProof("HDFC0001234"), "HDFCXXXX234");
    assert.equal(maskUtrForProof("636319847210"), "6363XXXX7210");

    const sampleProofInput = {
      withdrawNo: "WD-849210",
      amount: 4500,
      accountHolder: "RAHUL SHARMA",
      bankName: "HDFC Bank",
      accountNumber: "50100234567890",
      ifscCode: "HDFC0001234",
      bankUtr: "636319847210",
      settledAt: new Date(),
    };
    const proofPng = renderWithdrawalProofPng(sampleProofInput);
    // Valid PNG magic header: 0x89 0x50 0x4E 0x47
    assert.equal(proofPng[0], 0x89);
    assert.equal(proofPng[1], 0x50);
    assert.equal(proofPng[2], 0x4e);
    assert.equal(proofPng[3], 0x47);
    assert.ok(proofPng.byteLength > 20_000);

    const proofCaption = buildWithdrawalProofCaption(sampleProofInput);
    assert.ok(proofCaption.includes("Ra*** Sh***a"));
    assert.ok(proofCaption.includes("XXXXXX7890"));
    assert.equal(proofCaption.includes("50100234567890"), false);

    // Buy proof masking (clear name, XX-masked phone), magic-bytes guard & channel spam cooldowns
    assert.equal(maskPhoneNumber("9876543210"), "98XXXXXX10");
    const buyCaption = buildBuyProofCaption({
      orderNo: "ZKINR849210",
      buyerName: "Aarav Verma",
      buyerPhone: "9876543210",
      payAmount: 1000,
      commissionAmount: 60,
      totalWalletCredit: 1060,
      utr: "636319847210",
      verifiedAt: new Date(),
    });
    assert.ok(buyCaption.includes("Aarav Verma"));
    assert.ok(buyCaption.includes("98XXXXXX10"));
    assert.ok(buyCaption.includes("6%"));
    assert.equal(buyCaption.includes("9876543210"), false);

    assert.equal(hasValidImageMagicBytes(proofPng), "image/png");
    assert.equal(
      hasValidImageMagicBytes(Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 1, 2, 3, 4, 5, 6, 7])),
      "image/jpeg"
    );
    assert.equal(
      hasValidImageMagicBytes(Buffer.from("<html>fake image</html>")),
      null
    );

    resetChannelProofStateForTests();
    const baseMs = 1_750_000_000_000;
    assert.equal(
      canUserPostChannelProof({ kind: "withdraw", userId: "usr_a", nowMs: baseMs }),
      true
    );
    // Second withdrawal proof within 15m cooldown blocked
    assert.equal(
      canUserPostChannelProof({ kind: "withdraw", userId: "usr_a", nowMs: baseMs + 5000 }),
      false
    );
    assert.equal(
      canUserPostChannelProof({ kind: "buy", userId: "usr_a", nowMs: baseMs }),
      true
    );
    // Second buy proof within 10m cooldown blocked
    assert.equal(
      canUserPostChannelProof({ kind: "buy", userId: "usr_a", nowMs: baseMs + 5000 }),
      false
    );
    resetChannelProofStateForTests();
  } finally {
    server.close();
  }
});

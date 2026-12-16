// QQ 官方机器人桥接 · Render 版（零依赖 Node http）
// 架构：QQ 平台 Webhook 回调 -> 本服务验签/去重/存内存 inbox
//       miwu 主管带 BRIDGE_TOKEN 拉 /inbox、调 /reply 回复单聊。
// 凭据只读环境变量（Render 后台填）：QQ_BOT_APPID / QQ_BOT_SECRET / BRIDGE_TOKEN
// 可选：QQ_API_BASE（沙箱 https://sandbox.api.sgroup.qq.com）、QQ_ADMIN_OPENIDS（逗号分隔）
// 绝不打印密钥；日志只记事件类型与结果。
// 注意：Render 免费版会休眠且内存 inbox 重启即丢，只作联调/轻量桥接。

"use strict";
const http = require("node:http");
const crypto = require("node:crypto");

const TOKEN_URL = "https://bots.qq.com/app/getAppAccessToken";
const DEFAULT_API_BASE = "https://api.sgroup.qq.com";
const MAX_BODY_BYTES = 1024 * 1024;
const SIG_TOLERANCE_SEC = 600; // 签名时间戳容忍窗口 ±10 分钟
const PORT = Number(process.env.PORT) || 10000;

const env = {
  QQ_BOT_APPID: process.env.QQ_BOT_APPID || "",
  QQ_BOT_SECRET: process.env.QQ_BOT_SECRET || "",
  BRIDGE_TOKEN: process.env.BRIDGE_TOKEN || "",
  QQ_API_BASE: process.env.QQ_API_BASE || "",
  QQ_ADMIN_OPENIDS: process.env.QQ_ADMIN_OPENIDS || "",
};

// 内存 inbox：[{seq, message_id, event_id, openid, content, attachments, received_at, acked}]
const inbox = [];
const seenMessageIds = new Set();
const replyCounts = new Map(); // msg_id -> 已回复次数（msg_seq 递增）
let nextSeq = 1;
let tokenCache = { value: null, expiresAt: 0, appId: null };
let keyCache = { secretHash: null, privateKey: null, publicKey: null };
let lastOp13Diag = null; // 只记字段名/类型/长度，绝不记 token 值或密钥

// ---------- 工具 ----------
function sendJson(res, obj, status = 200) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(body);
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length || !a.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
function normalizeSecret(secret) {
  return String(secret || "").trim();
}

// ---------- Ed25519 密钥派生（与 Worker 版/官方 Go 示例一致） ----------
// seed = 把 botSecret 重复拼接直到 >=32 字节，再截断到 32 字节。
function deriveKeys(rawSecret) {
  const secret = normalizeSecret(rawSecret);
  const hash = crypto.createHash("sha256").update(secret).digest("hex");
  if (keyCache.secretHash === hash) return keyCache;
  let seedStr = secret;
  while (Buffer.byteLength(seedStr) < 32) seedStr = seedStr.repeat(2);
  const seed = Buffer.from(seedStr).subarray(0, 32);
  // PKCS8 前缀 + 32 字节 seed = Ed25519 私钥
  const prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const pkcs8 = Buffer.concat([prefix, seed]);
  const privateKey = crypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = crypto.createPublicKey(privateKey);
  keyCache = { secretHash: hash, privateKey, publicKey };
  return keyCache;
}
function signHex(secret, message) {
  const { privateKey } = deriveKeys(secret);
  return crypto.sign(null, Buffer.from(message), privateKey).toString("hex");
}
function verifySignature(secret, timestamp, rawBody, signatureHex) {
  if (!/^[0-9a-fA-F]{128}$/.test(signatureHex || "")) return false;
  const { publicKey } = deriveKeys(secret);
  try {
    return crypto.verify(null, Buffer.from(String(timestamp) + rawBody), publicKey, Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

// ---------- QQ OpenAPI ----------
async function getAccessToken() {
  const now = Date.now();
  if (tokenCache.value && tokenCache.appId === env.QQ_BOT_APPID && now < tokenCache.expiresAt - 120_000) {
    return tokenCache.value;
  }
  // 官方文档字段 appId/clientSecret；个别文档写 clientId，失败时兜底重试一次。
  for (const body of [
    { appId: env.QQ_BOT_APPID, clientSecret: normalizeSecret(env.QQ_BOT_SECRET) },
    { clientId: env.QQ_BOT_APPID, clientSecret: normalizeSecret(env.QQ_BOT_SECRET) },
  ]) {
    const resp = await fetch(TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.ok && data.access_token) {
      tokenCache = {
        value: data.access_token,
        appId: env.QQ_BOT_APPID,
        expiresAt: now + (Number(data.expires_in) || 7200) * 1000,
      };
      return tokenCache.value;
    }
  }
  throw new Error("getAppAccessToken failed");
}

async function sendC2C(openid, content, msgId) {
  const token = await getAccessToken();
  const apiBase = (env.QQ_API_BASE || DEFAULT_API_BASE).replace(/\/$/, "");
  const body = { content, msg_type: 0 };
  if (msgId) {
    const seq = (replyCounts.get(msgId) || 0) + 1;
    replyCounts.set(msgId, seq);
    body.msg_id = msgId;
    body.msg_seq = seq;
  }
  const resp = await fetch(`${apiBase}/v2/users/${encodeURIComponent(openid)}/messages`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `QQBot ${token}`,
      "X-Union-Appid": String(env.QQ_BOT_APPID),
    },
    body: JSON.stringify(body),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !(data.id || data.message_id)) {
    throw new Error(`send failed: HTTP ${resp.status} ${data.message || data.msg || ""}`.trim());
  }
  return data.id || data.message_id;
}

// ---------- 鉴权（miwu 主管接口） ----------
function checkBridgeToken(req) {
  if (!env.BRIDGE_TOKEN) return false;
  const auth = req.headers.authorization || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  const header = req.headers["x-bridge-token"] || "";
  return timingSafeEqual(bearer, env.BRIDGE_TOKEN) || timingSafeEqual(header, env.BRIDGE_TOKEN);
}

// ---------- 请求体 ----------
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("body too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

// ---------- Webhook 回调 ----------
function fieldDiag(value) {
  if (value === undefined) return null;
  return { type: typeof value, length: String(value).length };
}

async function handleWebhook(req, res, path) {
  if (!normalizeSecret(env.QQ_BOT_SECRET)) return sendJson(res, { error: "QQ_BOT_SECRET not configured" }, 500);
  const rawBody = await readBody(req);
  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return sendJson(res, { error: "invalid json" }, 400);
  }
  const sigHeader = req.headers["x-signature-ed25519"];
  const tsHeader = req.headers["x-signature-timestamp"];

  // op=13 回调地址验证，兼容 Worker 版已验证的结构变体：
  // op 顶层/d 内、数字/字符串；plain_token/event_ts 在 d 内或顶层（认 camelCase）；
  // event_ts 数字或字符串；无 op 但带 plain_token 也按验证处理。
  const dObj = payload && typeof payload.d === "object" && payload.d !== null ? payload.d : {};
  const opRaw = payload?.op !== undefined ? payload.op : dObj.op;
  const opLocation = payload?.op !== undefined ? "top" : dObj.op !== undefined ? "d" : null;
  const pickField = (names) => {
    for (const name of names) if (dObj[name] !== undefined) return { value: dObj[name], location: `d.${name}` };
    for (const name of names) if (payload?.[name] !== undefined) return { value: payload[name], location: `top.${name}` };
    return { value: undefined, location: null };
  };
  const plainPick = pickField(["plain_token", "plainToken"]);
  const tsPick = pickField(["event_ts", "eventTs"]);
  const isValidation = Number(opRaw) === 13 || plainPick.value !== undefined;
  if (isValidation) {
    const plainToken = plainPick.value === undefined ? "" : String(plainPick.value);
    const eventTs = tsPick.value === undefined ? "" : String(tsPick.value);
    const diag = {
      at: new Date().toISOString(),
      path,
      top_keys: payload && typeof payload === "object" ? Object.keys(payload) : [],
      d_keys: Object.keys(dObj),
      op: fieldDiag(opRaw),
      op_location: opLocation,
      plain_token: fieldDiag(plainPick.value),
      plain_token_location: plainPick.location,
      event_ts: fieldDiag(tsPick.value),
      event_ts_location: tsPick.location,
      has_sig_header: Boolean(sigHeader),
      has_ts_header: Boolean(tsHeader),
      result: null,
    };
    if (!plainToken || plainToken.length > 512 || !eventTs || eventTs.length > 32) {
      diag.result = "invalid_payload_400";
      lastOp13Diag = diag;
      console.log("op13 diag", JSON.stringify(diag));
      return sendJson(res, { error: "invalid validation payload" }, 400);
    }
    // op13 是无签名的回调地址验证引导请求，不做事件验签。
    const signature = signHex(env.QQ_BOT_SECRET, eventTs + plainToken);
    diag.result = "signed_200";
    lastOp13Diag = diag;
    console.log("op13 diag", JSON.stringify(diag));
    return sendJson(res, { plain_token: plainToken, signature });
  }

  // 其余回调必须验签：msg = X-Signature-Timestamp + 原始 body
  if (!sigHeader || !tsHeader) return sendJson(res, { error: "missing signature" }, 401);
  const tsNum = Number(tsHeader);
  if (!Number.isFinite(tsNum) || Math.abs(Date.now() / 1000 - tsNum) > SIG_TOLERANCE_SEC) {
    return sendJson(res, { error: "stale timestamp" }, 401);
  }
  if (!verifySignature(env.QQ_BOT_SECRET, tsHeader, rawBody, sigHeader)) {
    return sendJson(res, { error: "bad signature" }, 401);
  }

  if (payload.op === 1) return sendJson(res, { op: 11 }); // 心跳 ACK
  if (payload.op !== 0) return sendJson(res, { op: 12, d: 0 }); // 其他 op 直接确认

  // op=0 事件：只存单聊消息，其余事件确认后忽略
  if (payload.t === "C2C_MESSAGE_CREATE") {
    const d = payload.d || {};
    const openid = d.author?.user_openid || "";
    const admins = env.QQ_ADMIN_OPENIDS.split(",").map((s) => s.trim()).filter(Boolean);
    const messageId = String(d.id || payload.id || "");
    if ((!admins.length || admins.includes(openid)) && messageId && !seenMessageIds.has(messageId)) {
      seenMessageIds.add(messageId);
      inbox.push({
        seq: nextSeq++,
        message_id: messageId,
        event_id: String(payload.id || ""),
        openid,
        content: String(d.content || ""),
        attachments: d.attachments || [],
        received_at: new Date().toISOString(),
        acked: 0,
      });
      console.log("inbox +1", payload.t);
    }
  }
  return sendJson(res, { op: 12, d: 0 }); // HTTP Callback ACK，不回平台会重投
}

// ---------- 主管接口 ----------
function handleInbox(req, res, url) {
  if (!checkBridgeToken(req)) return sendJson(res, { error: "unauthorized" }, 401);
  const after = Number(url.searchParams.get("after") || 0);
  const limit = Math.min(Math.max(Number(url.searchParams.get("limit") || 50), 1), 200);
  const unackedOnly = url.searchParams.get("unacked") === "1";
  const messages = inbox
    .filter((m) => m.seq > after && (!unackedOnly || !m.acked))
    .slice(0, limit);
  return sendJson(res, {
    ok: true,
    messages,
    next_after: messages.length ? messages[messages.length - 1].seq : after,
  });
}

async function handleAck(req, res) {
  if (!checkBridgeToken(req)) return sendJson(res, { error: "unauthorized" }, 401);
  const body = JSON.parse((await readBody(req)) || "{}");
  const ids = Array.isArray(body.ids) ? body.ids.map(String).slice(0, 200) : [];
  if (!ids.length) return sendJson(res, { error: "ids required" }, 400);
  let acked = 0;
  for (const m of inbox) {
    if (ids.includes(m.message_id) && !m.acked) {
      m.acked = 1;
      acked++;
    }
  }
  return sendJson(res, { ok: true, acked });
}

async function handleReply(req, res) {
  if (!checkBridgeToken(req)) return sendJson(res, { error: "unauthorized" }, 401);
  const body = JSON.parse((await readBody(req)) || "{}");
  const openid = String(body.openid || "");
  const content = String(body.content || "");
  if (!openid || !content) return sendJson(res, { error: "openid and content required" }, 400);
  try {
    const sentId = await sendC2C(openid, content, body.msg_id ? String(body.msg_id) : null);
    return sendJson(res, { ok: true, sent_id: sentId });
  } catch (e) {
    return sendJson(res, { ok: false, error: String(e.message || e) }, 502);
  }
}

// ---------- 路由 ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const path = url.pathname.replace(/\/$/, "") || "/";
  try {
    if (path === "/health" && req.method === "GET") {
      return sendJson(res, {
        ok: true,
        service: "qq-bridge-render",
        time: new Date().toISOString(),
        configured: {
          appid: Boolean(env.QQ_BOT_APPID),
          secret: Boolean(env.QQ_BOT_SECRET),
          bridge_token: Boolean(env.BRIDGE_TOKEN),
        },
        inbox_size: inbox.length,
        last_op13_diag: lastOp13Diag,
      });
    }
    // 平台回调地址可填根域名、/webhook 或 /qq/webhook，三条路径同一处理。
    if ((path === "/" || path === "/webhook" || path === "/qq/webhook") && req.method === "POST") {
      return await handleWebhook(req, res, path);
    }
    if (path === "/inbox" && req.method === "GET") return handleInbox(req, res, url);
    if (path === "/inbox/ack" && req.method === "POST") return await handleAck(req, res);
    if (path === "/reply" && req.method === "POST") return await handleReply(req, res);
    if (path === "/" && req.method === "GET") {
      return sendJson(res, {
        ok: true,
        service: "qq-bridge-render",
        endpoints: ["/health", "/webhook", "/qq/webhook", "POST /", "/inbox", "/inbox/ack", "/reply"],
      });
    }
    return sendJson(res, { error: "not found" }, 404);
  } catch (e) {
    return sendJson(res, { error: "internal", detail: String(e.message || e) }, e.status || 500);
  }
});

if (require.main === module) {
  server.listen(PORT, () => console.log(`qq-bridge-render listening on ${PORT}`));
}

module.exports = { server, signHex, verifySignature, deriveKeys };

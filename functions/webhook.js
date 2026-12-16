// QQ 官方机器人桥接 · Cloudflare Pages Functions 版
// 架构：QQ 平台 Webhook 回调 -> 本 Function 验签/去重/存 D1
//       miwu 主管带 BRIDGE_TOKEN 拉 /inbox、调 /reply 回复单聊。
// 与 cloudflare-worker/src/index.js 逻辑一致，只是入口换成 Pages Functions
// 文件路由：本文件 = POST /webhook，其余路由文件从这里导入共享 handler。
// 凭据只读环境变量（Pages 项目后台填）：QQ_BOT_APPID / QQ_BOT_SECRET / BRIDGE_TOKEN
// D1 绑定名：DB。绝不打印密钥；日志只记事件类型与结果。

const TOKEN_URL = "https://bots.qq.com/app/getAppAccessToken";
const DEFAULT_API_BASE = "https://api.sgroup.qq.com";
const MAX_BODY_BYTES = 1024 * 1024;
const SIG_TOLERANCE_SEC = 600; // 签名时间戳容忍窗口 ±10 分钟

let tokenCache = { value: null, expiresAt: 0, appId: null };
let keyCache = { secretHash: null, privateKey: null, publicKey: null };
// 最近一次 op13 的结构诊断（只记字段名/类型/长度，绝不记 token 值或密钥）。
// 内存副本 + D1 持久化（health 请求可能落到不同 isolate，内存不可靠）。
let lastOp13Diag = null;

// ---------- 工具 ----------
export function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}
function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function b64urlToBytes(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return bytesToHex(digest);
}

// ---------- Ed25519 密钥派生（与官方 Go 示例一致） ----------
// seed = 把 botSecret 重复拼接直到 >=32 字节，再截断到 32 字节。
function normalizeSecret(secret) {
  return String(secret || "").trim();
}
async function deriveKeys(rawSecret) {
  const secret = normalizeSecret(rawSecret);
  const hash = await sha256Hex(secret);
  if (keyCache.secretHash === hash) return keyCache;
  let seedStr = secret;
  while (new TextEncoder().encode(seedStr).length < 32) seedStr = seedStr.repeat(2);
  const seed = new TextEncoder().encode(seedStr).slice(0, 32);
  // PKCS8 前缀 + 32 字节 seed = Ed25519 私钥
  const prefix = hexToBytes("302e020100300506032b657004220420");
  const pkcs8 = new Uint8Array(prefix.length + seed.length);
  pkcs8.set(prefix, 0);
  pkcs8.set(seed, prefix.length);
  const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", privateKey);
  const publicKey = await crypto.subtle.importKey(
    "raw", b64urlToBytes(jwk.x), { name: "Ed25519" }, false, ["verify"]
  );
  keyCache = { secretHash: hash, privateKey, publicKey };
  return keyCache;
}
async function signHex(secret, message) {
  const { privateKey } = await deriveKeys(secret);
  const sig = await crypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(message));
  return bytesToHex(sig);
}
async function verifySignature(secret, timestamp, rawBody, signatureHex) {
  const sig = hexToBytes(signatureHex || "");
  if (!sig || sig.length !== 64) return false;
  const { publicKey } = await deriveKeys(secret);
  const msg = new TextEncoder().encode(String(timestamp) + rawBody);
  try {
    return await crypto.subtle.verify("Ed25519", publicKey, sig, msg);
  } catch {
    return false;
  }
}

// ---------- QQ OpenAPI ----------
async function getAccessToken(env) {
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

async function sendMessage(env, kind, targetId, content, msgId) {
  const token = await getAccessToken(env);
  const apiBase = (env.QQ_API_BASE || DEFAULT_API_BASE).replace(/\/$/, "");
  const body = { content, msg_type: 0 };
  if (msgId) {
    // 被动回复：msg_id + 递增 msg_seq（同条消息多次回复序号不能重复）
    let seq = 1;
    if (env.DB) {
      const row = await env.DB.prepare(
        "SELECT COUNT(*) AS c FROM replies WHERE msg_id = ?"
      ).bind(msgId).first();
      seq = (row?.c || 0) + 1;
    }
    body.msg_id = msgId;
    body.msg_seq = seq;
  }
  const path = kind === "group" ? `/v2/groups/${encodeURIComponent(targetId)}/messages` : `/v2/users/${encodeURIComponent(targetId)}/messages`;
  const resp = await fetch(`${apiBase}${path}`, {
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
  const sentId = data.id || data.message_id;
  if (env.DB) {
    await env.DB.prepare(
      "INSERT INTO replies (openid, content, msg_id, sent_id, created_at) VALUES (?, ?, ?, ?, ?)"
    ).bind(kind === "group" ? `group:${targetId}` : targetId, content, msgId || null, sentId, new Date().toISOString()).run();
  }
  return sentId;
}

// ---------- 鉴权（miwu 主管接口） ----------
function checkBridgeToken(request, env) {
  if (!env.BRIDGE_TOKEN) return false;
  const auth = request.headers.get("Authorization") || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  const header = request.headers.get("X-Bridge-Token") || "";
  return timingSafeEqual(bearer, env.BRIDGE_TOKEN) || timingSafeEqual(header, env.BRIDGE_TOKEN);
}

// ---------- op13 结构诊断（安全：只记字段名/类型/长度） ----------
function fieldDiag(value) {
  if (value === undefined) return null;
  return { type: typeof value, length: String(value).length };
}
async function recordOp13Diag(env, diag) {
  lastOp13Diag = diag;
  console.log("op13 diag", JSON.stringify(diag));
  if (!env.DB) return;
  try {
    await env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS op13_diag (id INTEGER PRIMARY KEY, diag TEXT NOT NULL, updated_at TEXT NOT NULL)"
    ).run();
    await env.DB.prepare(
      "INSERT INTO op13_diag (id, diag, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET diag = excluded.diag, updated_at = excluded.updated_at"
    ).bind(JSON.stringify(diag), diag.at).run();
  } catch {
    // 诊断落盘失败不影响回调应答
  }
}
async function readOp13Diag(env) {
  if (env.DB) {
    try {
      const row = await env.DB.prepare("SELECT diag FROM op13_diag WHERE id = 1").first();
      if (row?.diag) return JSON.parse(row.diag);
    } catch {
      // 表未建等情况回退内存副本
    }
  }
  return lastOp13Diag;
}

// ---------- Webhook 回调（POST /webhook、POST /、POST /qq/webhook 共用） ----------
export async function handleWebhook(request, env) {
  if (!normalizeSecret(env.QQ_BOT_SECRET)) return json({ error: "QQ_BOT_SECRET not configured" }, 500);
  const rawBody = await request.text();
  if (new TextEncoder().encode(rawBody).length > MAX_BODY_BYTES) {
    return json({ error: "body too large" }, 413);
  }
  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return json({ error: "invalid json" }, 400);
  }
  const sigHeader = request.headers.get("X-Signature-Ed25519");
  const tsHeader = request.headers.get("X-Signature-Timestamp");

  // op=13 回调地址验证。兼容多种结构：
  // - op 在顶层或 d 内，数字 13 或字符串 "13"；
  // - plain_token / event_ts 在 d 内或顶层（也认 camelCase 别名）；
  // - event_ts 数字或字符串，签名用其十进制字符串形式。
  // 无 op 但带 plain_token 的请求也按验证请求处理。
  const dObj = payload && typeof payload.d === "object" && payload.d !== null ? payload.d : {};
  const opRaw = payload?.op !== undefined ? payload.op : dObj.op;
  const opLocation = payload?.op !== undefined ? "top" : dObj.op !== undefined ? "d" : null;
  const pickField = (names) => {
    for (const name of names) {
      if (dObj[name] !== undefined) return { value: dObj[name], location: `d.${name}` };
    }
    for (const name of names) {
      if (payload?.[name] !== undefined) return { value: payload[name], location: `top.${name}` };
    }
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
      path: new URL(request.url).pathname,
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
      await recordOp13Diag(env, diag);
      return json({ error: "invalid validation payload" }, 400);
    }
    // op13 是无签名的回调地址验证引导请求，不做事件验签。
    const signature = await signHex(env.QQ_BOT_SECRET, eventTs + plainToken);
    diag.result = "signed_200";
    await recordOp13Diag(env, diag);
    return json({ plain_token: plainToken, signature });
  }

  // 其余回调必须验签：msg = X-Signature-Timestamp + 原始 body
  if (!sigHeader || !tsHeader) return json({ error: "missing signature" }, 401);
  const tsNum = Number(tsHeader);
  if (!Number.isFinite(tsNum) || Math.abs(Date.now() / 1000 - tsNum) > SIG_TOLERANCE_SEC) {
    return json({ error: "stale timestamp" }, 401);
  }
  const ok = await verifySignature(env.QQ_BOT_SECRET, tsHeader, rawBody, sigHeader);
  if (!ok) return json({ error: "bad signature" }, 401);

  if (payload.op === 1) return json({ op: 11 }); // 心跳 ACK
  if (payload.op !== 0) return json({ op: 12, d: 0 }); // 其他 op 直接确认

  // op=0 事件：存单聊与群消息（群@机器人 / 群消息），其余事件确认后忽略
  const GROUP_EVENTS = ["GROUP_AT_MESSAGE_CREATE", "GROUP_MESSAGE_CREATE"];
  if ((payload.t === "C2C_MESSAGE_CREATE" || GROUP_EVENTS.includes(payload.t)) && env.DB) {
    const d = payload.d || {};
    const isGroup = GROUP_EVENTS.includes(payload.t);
    const groupOpenid = d.group_openid || d.group_id || "";
    const authorId = d.author?.member_openid || d.author?.user_openid || d.author?.id || "";
    // 群消息 openid 字段存 "group:<group_openid>" 前缀标识，兼容现有表结构
    const openid = isGroup ? `group:${groupOpenid}` : (d.author?.user_openid || "");
    // content 去掉 @ 占位（<@!id> / <@id>）并 trim
    const content = String(d.content || "").replace(/<@!?[^>]+>/g, "").trim();
    const admins = (env.QQ_ADMIN_OPENIDS || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (openid && openid !== "group:" && (!admins.length || admins.includes(authorId) || admins.includes(openid))) {
      // message_id 主键 + INSERT OR IGNORE 实现去重（平台重投不重复入箱）
      await env.DB.prepare(
        `INSERT OR IGNORE INTO messages
         (message_id, event_id, openid, content, attachments, raw, received_at, acked)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0)`
      ).bind(
        String(d.id || payload.id || ""),
        String(payload.id || ""),
        openid,
        content,
        JSON.stringify(d.attachments || []),
        rawBody,
        new Date().toISOString()
      ).run();
    }
  }
  return json({ op: 12, d: 0 }); // HTTP Callback ACK，不回平台会重投
}

// ---------- 健康检查（GET /health） ----------
export async function handleHealth(request, env) {
  return json({
    ok: true,
    service: "qq-bridge-pages",
    time: new Date().toISOString(),
    configured: {
      appid: Boolean(env.QQ_BOT_APPID),
      secret: Boolean(env.QQ_BOT_SECRET),
      bridge_token: Boolean(env.BRIDGE_TOKEN),
      db: Boolean(env.DB),
    },
    // 最近一次 op13 结构诊断：只有字段名/类型/长度，无 token 值、无密钥。
    last_op13_diag: await readOp13Diag(env),
  });
}

// ---------- 主管接口 ----------
export async function handleInbox(request, env) {
  if (!checkBridgeToken(request, env)) return json({ error: "unauthorized" }, 401);
  if (!env.DB) return json({ error: "DB binding missing" }, 500);
  const url = new URL(request.url);
  const after = Number(url.searchParams.get("after") || 0);
  const limit = Math.min(Math.max(Number(url.searchParams.get("limit") || 50), 1), 200);
  const unackedOnly = url.searchParams.get("unacked") === "1";
  const sql = unackedOnly
    ? "SELECT rowid, message_id, event_id, openid, content, attachments, received_at, acked FROM messages WHERE rowid > ? AND acked = 0 ORDER BY rowid ASC LIMIT ?"
    : "SELECT rowid, message_id, event_id, openid, content, attachments, received_at, acked FROM messages WHERE rowid > ? ORDER BY rowid ASC LIMIT ?";
  const { results } = await env.DB.prepare(sql).bind(after, limit).all();
  const messages = (results || []).map((r) => ({
    ...r,
    type: String(r.openid || "").startsWith("group:") ? "group" : "c2c",
    group_openid: String(r.openid || "").startsWith("group:") ? String(r.openid).slice(6) : null,
    attachments: JSON.parse(r.attachments || "[]"),
  }));
  return json({ ok: true, messages, next_after: messages.length ? messages[messages.length - 1].rowid : after });
}

export async function handleAck(request, env) {
  if (!checkBridgeToken(request, env)) return json({ error: "unauthorized" }, 401);
  if (!env.DB) return json({ error: "DB binding missing" }, 500);
  const body = await request.json().catch(() => ({}));
  const ids = Array.isArray(body.ids) ? body.ids.map(String).slice(0, 200) : [];
  if (!ids.length) return json({ error: "ids required" }, 400);
  const placeholders = ids.map(() => "?").join(",");
  const res = await env.DB.prepare(
    `UPDATE messages SET acked = 1 WHERE message_id IN (${placeholders})`
  ).bind(...ids).run();
  return json({ ok: true, acked: res.meta?.changes ?? ids.length });
}

export async function handleReply(request, env) {
  if (!checkBridgeToken(request, env)) return json({ error: "unauthorized" }, 401);
  const body = await request.json().catch(() => ({}));
  const openid = String(body.openid || "");
  const groupOpenid = String(body.group_openid || (openid.startsWith("group:") ? openid.slice(6) : ""));
  const content = String(body.content || "");
  if ((!openid && !groupOpenid) || !content) return json({ error: "openid/group_openid and content required" }, 400);
  try {
    const sentId = groupOpenid
      ? await sendMessage(env, "group", groupOpenid, content, body.msg_id ? String(body.msg_id) : null)
      : await sendMessage(env, "c2c", openid, content, body.msg_id ? String(body.msg_id) : null);
    return json({ ok: true, sent_id: sentId });
  } catch (e) {
    return json({ ok: false, error: String(e.message || e) }, 502);
  }
}

// Pages Functions 入口：POST /webhook
export async function onRequestPost({ request, env }) {
  try {
    return await handleWebhook(request, env);
  } catch (e) {
    return json({ error: "internal", detail: String(e.message || e) }, 500);
  }
}

// 供本地自测导入（不影响 Pages 部署）
export const __test = { signHex, verifySignature, deriveKeys };

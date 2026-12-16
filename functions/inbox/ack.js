// POST /inbox/ack —— 主管标记消息已处理（需 BRIDGE_TOKEN）
import { handleAck, json } from "../webhook.js";

export async function onRequestPost({ request, env }) {
  try {
    return await handleAck(request, env);
  } catch (e) {
    return json({ error: "internal", detail: String(e.message || e) }, 500);
  }
}

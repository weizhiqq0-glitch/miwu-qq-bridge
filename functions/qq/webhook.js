// POST /qq/webhook —— 回调地址别名，与 /webhook 同一处理
import { handleWebhook, json } from "../webhook.js";

export async function onRequestPost({ request, env }) {
  try {
    return await handleWebhook(request, env);
  } catch (e) {
    return json({ error: "internal", detail: String(e.message || e) }, 500);
  }
}

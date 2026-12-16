// POST /reply —— 主管回复单聊（需 BRIDGE_TOKEN）
import { handleReply, json } from "./webhook.js";

export async function onRequestPost({ request, env }) {
  try {
    return await handleReply(request, env);
  } catch (e) {
    return json({ error: "internal", detail: String(e.message || e) }, 500);
  }
}

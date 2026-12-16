// GET /inbox?after=<rowid>&limit=50&unacked=1 —— 主管拉消息（需 BRIDGE_TOKEN）
import { handleInbox, json } from "../webhook.js";

export async function onRequestGet({ request, env }) {
  try {
    return await handleInbox(request, env);
  } catch (e) {
    return json({ error: "internal", detail: String(e.message || e) }, 500);
  }
}

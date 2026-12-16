// GET /health —— 健康检查（免令牌，不露密钥值，只报是否已配置 + op13 结构诊断）
import { handleHealth, json } from "./webhook.js";

export async function onRequestGet({ request, env }) {
  try {
    return await handleHealth(request, env);
  } catch (e) {
    return json({ error: "internal", detail: String(e.message || e) }, 500);
  }
}

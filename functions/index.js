// / —— GET 返回服务说明；POST 走同一 webhook 处理（回调地址可填根域名）
import { handleWebhook, json } from "./webhook.js";

export async function onRequest({ request, env }) {
  try {
    if (request.method === "POST") return await handleWebhook(request, env);
    if (request.method === "GET") {
      return json({
        ok: true,
        service: "qq-bridge-pages",
        endpoints: ["/health", "/webhook", "/qq/webhook", "POST /", "/inbox", "/inbox/ack", "/reply"],
      });
    }
    return json({ error: "method not allowed" }, 405);
  } catch (e) {
    return json({ error: "internal", detail: String(e.message || e) }, 500);
  }
}

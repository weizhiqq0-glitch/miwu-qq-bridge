# QQ 桥接 · Render 版

零依赖 Node 服务，替代 workers.dev 回调地址（平台请求到不了 Cloudflare 时用）。

## 部署（Render 免费 Web Service）
1. Render Dashboard → New → Web Service，连接含本目录的仓库（Root Directory 填本目录），或用 Blueprint 读 `render.yaml`。
2. Runtime: Node；Build Command: `true`（无依赖）；Start Command: `node server.js`；Health Check Path: `/health`；Plan: Free。
3. 环境变量：`QQ_BOT_APPID`、`QQ_BOT_SECRET`、`BRIDGE_TOKEN`（与 Worker 版同一 BRIDGE_TOKEN 可复用）；可选 `QQ_API_BASE`（沙箱）、`QQ_ADMIN_OPENIDS`。`PORT` 由 Render 自动注入，不要手动填。
4. 部署后回调地址填 `https://<服务名>.onrender.com/webhook`（根路径 `/` 与 `/qq/webhook` 也可）。

## 接口
- `POST /`、`/webhook`、`/qq/webhook`：QQ 回调（op13 签名、op0 验签存内存 inbox、ACK op12）
- `GET /health`：配置布尔值 + 最近 op13 结构诊断（无 token 值、无密钥）
- `GET /inbox?after=&unacked=1`、`POST /inbox/ack`、`POST /reply`：带 `Authorization: Bearer <BRIDGE_TOKEN>`

## 注意
- 免费版闲置会休眠，首个请求冷启动约几十秒；平台验证/重投可能受影响，联调时先访问 `/health` 唤醒。
- inbox 在内存，重启/休眠恢复后丢失；只作联调与轻量桥接，长期方案回 D1/数据库版。

## 本地自测
`node test/selftest.js`（假密钥，op13 真签名验证 + op0 入箱去重 + 鉴权）

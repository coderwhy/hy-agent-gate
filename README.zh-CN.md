# hy-agent-gate（简体中文文档）

**面向云端 Coding Agent 的自托管零信任密钥代理与桌面端 Passkey（Touch ID）审批网关。**

> 你的云端编程代理（Claude Projects、Codex Cloud、Cursor Cloud、Gemini CLI、OpenHands、Docker / E2B / Daytona 沙箱）永远拿不到真实 API Key；它们只能申请**短期有效、带美元预算上限**的 Grant Token，由你在电脑浏览器通过 **Mac Touch ID / Windows Hello / 1Password Passkey** 逐条批准，真实密钥仅在网关代理层注入。

### 🎮 在线交互式 Playground（无需 `docker compose`，打开网页 30 秒体验）

👉 **[https://coderwhy.github.io/hy-agent-gate/](https://coderwhy.github.io/hy-agent-gate/)**

纯前端浏览器运行（真实 Web Crypto 签名 + 支持触发本机 Touch ID / Passkey），无需启动任何服务器即可完整体验：**云端 Agent 申领 Grant → 飞书/企微/钉钉/Slack 审批卡片 → Touch ID 精确意图签批 → 模拟 Agent 死循环触发 `HTTP 402` 硬预算熔断与 Fail-Closed `503` 保护**。

![传统密钥裸奔 vs hy-agent-gate 零信任对比](./docs/assets/diagram_1_pain_vs_solution.png)

![hy-agent-gate 零信任审批与代理完整流程图](./docs/assets/diagram_2_approval_flow.png)

---

## 核心特性（专为企业私有化与国内网络优化）

1. **单台云服务器一键拉起**：标准 `docker compose up -d`（PostgreSQL 17 + Node 22 + Caddy 自动 HTTPS），零第三方云依赖、数据与审计日志 100% 留在企业私有网络内。
2. **真密钥永不进入沙箱**：上游密钥使用 **AES-256-GCM**（HKDF 派生密钥）加密落库；任何 API 均不返回明文；沙箱通过标准环境变量（`OPENAI_BASE_URL`、`ANTHROPIC_BASE_URL` 等）无缝走代理，零业务代码改造。
3. **精确意图 Passkey 签名**：每个申请都会生成规范化请求的 SHA-256 哈希，绑定进 WebAuthn Challenge，确保你用 Touch ID 签署的就是屏幕上看到的 Agent、权限、时长与预算上限。
4. **国内 + 海外模型全覆盖与智能分流**：内置支持 **DeepSeek、通义千问（DashScope）、火山方舟（Ark）、Kimi（Moonshot）、智谱（GLM）** 以及 **OpenAI、Anthropic、Gemini、OpenRouter、Cloudflare、GitHub** 与自定义 HTTP API；配置 `UPSTREAM_HTTPS_PROXY` 后，海外接口走企业合规代理，国内接口自动直连。
5. **同时兼容两种云端研发模式 + CI/CD 无密发布**：
   * **模式 A（第一方云环境）**：内置 Streamable HTTP **MCP Server（`/mcp`）** 与一键云启动脚本（`/bootstrap.sh`），直接接入 Claude Projects / Codex Cloud / Cursor / Gemini CLI。
   * **模式 B（自托管云沙箱）**：零依赖 CLI（`hy-agent-gate run -- <cmd>`）为 Docker / Daytona / E2B 沙箱注入内存临时凭证，进程退出自动吊销。
   * **模式 C（CI/CD OIDC 审批发版）**：GitHub Actions / GitLab CI 无需存放任何常驻部署密钥，通过 OIDC JWT 向 `/v1/ci/token` 换取人工批准的一次性部署凭证。
6. **企业 IM 审批卡片联动（飞书 / 企业微信 / 钉钉 / Slack）**：内置加密 Webhook 推送与官方 HMAC-SHA256 签名（详见 [docs/notifications-im.md](./docs/notifications-im.md)），支持按风险等级分群路由，在 IM 群里点一下审批按钮直接跳转桌面端 Touch ID 签批，无需时刻盯着 Web 后台。
7. **硬预算熔断 + Fail-Closed 安全保护**：零延迟 SSE 流式透传并实时统计 Token/美元花费，超额直接返回 `402` 熔断；支持一键吊销单个 Grant 或直接击杀整个沙箱环境（`env_id`）；吊销列表失联超时自动进入 **Fail-Closed（`503` 全部拒绝）**。

---

## 一分钟部署（单台云服务器）

![个人与企业团队三种接入模式与风险分群治理全景图](./docs/assets/diagram_3_enterprise_rollout.png)

```bash
git clone https://github.com/coderwhy/hy-agent-gate.git
cd hy-agent-gate
cp .env.example .env
# 修改 .env 中的域名、数据库密码、MASTER_KEY（openssl rand -hex 32）与 ADMIN_BOOTSTRAP_TOKEN
docker compose up -d
```

* 如部署在**企业内网（无公网域名）**：编辑 `Caddyfile` 取消 `# tls internal` 注释即可启用内网自签 HTTPS（满足浏览器 WebAuthn 必须 HTTPS 的要求）。
* 打开 `https://<你的域名>` → 用 `ADMIN_BOOTSTRAP_TOKEN` 首次登录 → 点击注册 **Touch ID / Passkey** → 在 **Secrets Vault** 填入上游密钥即可开始使用。

---

## 本地开发与验证

```bash
pnpm install
pnpm build
pnpm test
pnpm dev
```

启动后访问 `http://localhost:8787`（浏览器在 `localhost` 下原生允许 WebAuthn / Touch ID，无需配证书）。

# 企业 IM 审批卡片配置指南（飞书 / 企业微信 / 钉钉 / Slack）

配置好企业 IM 机器人后，团队成员无需一直开着 Web 后台：每当云端 Coding Agent 或 GitHub Actions CI 发起权限/发版请求、或触发预算熔断告警（`402`）时，`hy-agent-gate` 会自动向对应群推送**带风险色标、精确 Scope、预算上限与核验码的交互卡片**；点击卡片按钮直接跳转到桌面端对应的审批项，刷 **Mac Touch ID / Windows Hello / 1Password Passkey** 即可一键放行。

> 所有 Webhook URL（内含机器人 Token）与加签密钥均以 **AES-256-GCM 加密** 存储在数据库中，绝不明文落库或经 API 返回。飞书、企业微信、钉钉默认**国内直连**，Slack 自动复用 `UPSTREAM_HTTPS_PROXY`（如已配置）。

---

## 1. 飞书 / Lark（Interactive 交互卡片 + HMAC-SHA256 签名）

1. 在飞书群 → **设置 → 群机器人 → 添加机器人 → 自定义机器人**。
2. 复制 Webhook 地址（形如 `https://open.feishu.cn/open-apis/bot/v2/hook/xxxx`）。
3. 建议勾选 **签名校验**，复制生成的签名密钥（Secret）。
4. 在桌面控制台 **IM Cards** 标签页（或在 `.env` 中配置 `SEED_NOTIFY_FEISHU_URL` + `SEED_NOTIFY_FEISHU_SECRET`）保存并点击 **Send Test Card** 验证。

* 卡片头部颜色自动随风险等级切换：低风险（绿）、中风险（橙）、高风险/CI 生产发版（红）。

---

## 2. 企业微信 WeCom（`template_card` 文本通知卡片）

1. 在企业微信群 → 右上角 **添加群机器人 → 新创建一个机器人**。
2. 复制 Webhook 地址（形如 `https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx`）。
3. 在桌面控制台 **IM Cards** 标签页（或 `.env` 配置 `SEED_NOTIFY_WECOM_URL`）添加并点击 **Send Test Card**。

* 点击卡片底部跳转按钮或卡片主体，直接打开桌面端对应 Grant 的 Touch ID 签批界面。

---

## 3. 钉钉 DingTalk（`actionCard` + 官方 HMAC-SHA256 URL 加签）

1. 在钉钉群 → **群设置 → 机器人 → 添加机器人 → 自定义（Webhook）**。
2. 安全设置推荐勾选 **加签**，复制 `SEC...` 开头的密钥与 Webhook URL（`https://oapi.dingtalk.com/robot/send?access_token=xxxx`）。
3. 在桌面控制台 **IM Cards**（或 `.env` 配置 `SEED_NOTIFY_DINGTALK_URL` + `SEED_NOTIFY_DINGTALK_SECRET`）保存并点击 **Send Test Card**。

---

## 4. Slack（Block Kit 交互卡片）

1. 在 Slack App 管理台启用 **Incoming Webhooks**，添加到目标审批频道，获取 `https://hooks.slack.com/services/...`。
2. 在桌面控制台 **IM Cards**（或 `.env` 配置 `SEED_NOTIFY_SLACK_URL`）添加并点击 **Send Test Card**。

---

## 5. 按风险分级路由（团队最佳实践）

你可以同时添加多个 IM 渠道并设置不同的 **Minimum Risk Level**：
* **研发群（飞书/企微）**：`Minimum Risk Level = low`，接收所有日常云端 Coding Agent 模型请求与预算熔断告警。
* **SRE / 安全运维群（钉钉/Slack）**：`Minimum Risk Level = high`，**只接收**高风险写权限、基础设施 API 变更与 CI/CD 生产发布审批卡片，避免消息噪音。

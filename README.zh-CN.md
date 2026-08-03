# VibeBar Probe

`vibebar-probe` 是 [Vibe Bar](https://github.com/AstroQore/vibe-bar) 的远端探针设计。
它是普通守护进程，不是 AI agent：在产生 CLI 日志的机器上解析 token 元数据，
只向 Vibe Bar 主机回报经过规范化、去内容化并加密的用量事实。

> 当前状态：仅完成设计。本仓库还没有采集器、relay、安装器或任何部署。

## 产品边界

- Vibe Bar 继续保持纯 Swift/macOS 菜单栏应用。
- VibeBar Probe 是独立的跨平台守护进程，第一阶段面向 systemd Linux。
- 可选 relay 只暂存端到端加密批次，使服务器和 Mac 不必同时在线。
- Provider 凭据、提示词、回复、工作目录、邮箱和原始会话日志永不离开被采集机器。

第一批数据源为 Codex CLI、Claude Code、AntiGravity CLI（`agy`）和 Grok CLI。

## 设计文档

- [架构](docs/ARCHITECTURE.md)
- [v1 协议草案](docs/PROTOCOL-V1.md)
- [安全与隐私](docs/SECURITY.md)
- [独立仓库决策](docs/ADR-0001-SEPARATE-REPOSITORY.md)

## 明确不做

- 探针不是 AI agent，绝不调用模型。
- 不上传、复制或复用 provider 凭据。
- 不把单机 token 活动误称为账号级订阅额度用量。
- 不在被采集机器上暴露 SSH 或入站 HTTP 端口。

项目许可证与公开发布方式留待初版设计批准后决定。

# VibeBar Probe

`vibebar-probe` 是 [Vibe Bar](https://github.com/AstroQore/vibe-bar) 的远端探针。
它是普通守护进程，不是 AI agent：在产生 CLI 日志的机器上解析 token 元数据，
只向 Vibe Bar 主机回报经过规范化、去内容化并加密的用量事实。

> 当前状态：Linux 薄切片已经实现本地解析、SQLite 事实账本、持久化密文
> outbox 和只出站 Relay 上传；尚未部署到生产环境。

## 产品边界

- Vibe Bar 继续保持纯 Swift/macOS 菜单栏应用。
- VibeBar Probe 是独立的跨平台守护进程，第一阶段面向 systemd Linux。
- 可选 relay 只暂存端到端加密批次，使服务器和 Mac 不必同时在线。
- Provider 凭据、提示词、回复、工作目录、邮箱和原始会话日志永不离开被采集机器。

第一批数据源为 Codex CLI、Claude Code、AntiGravity CLI（`agy`）和 Grok CLI。

## 本地测试

```sh
python3 -m venv .venv
.venv/bin/pip install -e .
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

守护进程不开放入站端口。`vibebar-probe init-identity` 创建 mode-0600 的
P-256 身份；`run-once` 执行一次扫描/上传，`run` 持续重试持久化 outbox。

## 纳管

工作区管理员在 Vibe Bar 控制台签发一次性纳管码，然后在被采集机器上执行：

```sh
vibebar-probe enroll --code VB-XXXXX-XXXXX \
  --control-url https://control.example.invalid \
  --alias "Example build server"
```

`enroll` 在身份文件缺失时先创建身份，用纳管码换取设备凭据，随后写出
`credential.json` 和配置文件（两者都是 mode 0600，与 `--config` 指定的路径
同目录）。未加 `--force` 时拒绝覆盖已有文件；打印的 JSON 摘要不含
relay bearer token。`--control-url` 必须是 HTTPS；仅当 `http://` 指向回环
主机（`127.0.0.0/8`、`::1` 或 `localhost`）时才允许用于本地测试；工作区
必须已有活跃 Core 才能纳管探针。

## 多工作区

一台机器可以同时加入多个工作区。每个 `--profile` 都是一次独立纳管，拥有各自的
身份密钥、配置、凭据、事实账本、outbox 和 systemd 实例，不同工作区看到的探针身份
互不相同。

```sh
vibebar-probe enroll --profile team2 \
  --code VB-XXXXX-XXXXX \
  --control-url https://control.example.invalid
sudo systemctl enable --now vibebar-probe@team2
```

profile 名称为 1 到 32 个 `[a-z0-9-]` 字符，对应
`/etc/vibebar-probe/profiles/<name>/config.json`、
`/var/lib/vibebar-probe/profiles/<name>/identity.json` 和
`/var/lib/vibebar-probe/profiles/<name>/probe.sqlite3`。显式传入的
`--config`、`--identity`、`--state`，以及 `VIBEBAR_PROBE_CONFIG`、
`VIBEBAR_PROBE_IDENTITY`、`VIBEBAR_PROBE_STATE` 环境变量，优先级仍高于
profile 推导。

默认 profile 就是原来的 `vibebar-probe` 服务，仍使用
`/etc/vibebar-probe/config.json` 布局，行为不变；
`deploy/systemd/vibebar-probe@.service` 是给具名 profile 用的模板单元，
沿用同样的加固配置，并共享 `vibebar-probe` 状态与配置目录。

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

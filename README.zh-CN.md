# VibeBar Probe

`vibebar-probe` 是 [Vibe Bar](https://github.com/AstroQore/vibe-bar) 的远端探针。
它是普通守护进程，不是 AI agent：在产生 CLI 日志的机器上解析 token 元数据，
只向 Vibe Bar 主机回报经过规范化、去内容化并加密的用量事实。

> 当前状态：Linux x86-64 服务已通过官方 Relay 与 macOS Core 端到端运行。
> `0.2.x` 开始提供单文件可执行程序以及带校验、回滚的安装/更新工具；源码安装
> 仅用于开发。

## 产品边界

- Vibe Bar 继续保持纯 Swift/macOS 菜单栏应用。
- VibeBar Probe 是独立的跨平台守护进程，第一阶段面向 systemd Linux。
- 可选 relay 只暂存端到端加密批次，使服务器和 Mac 不必同时在线。
- Provider 凭据、提示词、回复、工作目录、邮箱和原始会话日志永不离开被采集机器。

第一批数据源为 Codex CLI、Claude Code、AntiGravity CLI（`agy`）和 Grok CLI。

## 安装 Linux 二进制

官方包当前支持 64 位 systemd Linux。从公开 GitHub Release 下载压缩包和校验
文件，先校验再解压安装：

```sh
gh release download v0.2.1 --repo AstroQore/vibebar-probe \
  --pattern 'vibebar-probe-0.2.1-linux-x86_64.tar.gz*'
sha256sum -c vibebar-probe-0.2.1-linux-x86_64.tar.gz.sha256
tar -xzf vibebar-probe-0.2.1-linux-x86_64.tar.gz
cd vibebar-probe-0.2.1-linux-x86_64
sudo ./install.sh                  # 默认观察 /root
# 或：sudo ./install.sh --observe-user example
```

安装器不开放任何端口。程序以不可变版本安装在
`/opt/vibebar-probe/releases/`，`current` 软链原子切换；配置与状态始终独立存放
在 `/etc/vibebar-probe` 和 `/var/lib/vibebar-probe`。

在 Vibe Bar 控制台创建一次性 Probe 码后执行纳管。CLI 会安全提示输入码，不会把
它写入 shell 历史：

```sh
sudo /opt/vibebar-probe/current/vibebar-probe enroll \
  --control-url https://vibebar.aqor.io \
  --home-directory /root \
  --alias "My server"
sudo systemctl enable --now vibebar-probe.service
sudo systemctl status --no-pager vibebar-probe.service
sudo /opt/vibebar-probe/current/vibebar-probe status
```

### 更新与回滚

同样下载并校验新版本，解压后执行：

```sh
sudo /usr/local/sbin/vibebar-probe-update \
  --bundle "$PWD/vibebar-probe-<version>-linux-x86_64"
```

更新器会校验二进制、执行离线自检、停止活跃 Probe 服务、备份
`/var/lib/vibebar-probe`、原子切换 `current`，并确认服务保持运行；失败时自动切回
上个版本。纳管凭据和持久化 outbox 不会被更新流程修改。

旧的 `0.1.x` 源码/virtualenv 安装还没有内置更新器。首次升级请运行一次 `0.2.1`
安装器，把它迁移到不可变二进制目录；原有纳管配置、身份、状态和待发 outbox 都会
保留。迁移只会删除可识别的旧 Python `ExecStart`/`PYTHONPATH` 覆盖，并保留其他
systemd 设置；遇到不完整或未知覆盖时会拒绝迁移并回滚，交由管理员检查。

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
vibebar-probe enroll \
  --control-url https://control.example.invalid \
  --alias "Example build server"
```

省略 `--code` 时，`enroll` 会安全提示输入；随后在身份文件缺失时先创建身份，
用纳管码换取设备凭据，再写出
`credential.json` 和配置文件（两者都是 mode 0600，与 `--config` 指定的路径
同目录）。未加 `--force` 时拒绝覆盖已有文件；打印的 JSON 摘要既不含
relay bearer token，也不含 control token。`--control-url` 必须是 HTTPS；仅当
`http://` 指向回环主机（`127.0.0.0/8`、`::1` 或 `localhost`）时才允许用于本地
测试；工作区必须已有活跃 Core 才能纳管探针。

## 自动跟随 Core 轮换

探针只面向一个收件人加密：工作区当前活跃的 Core。吊销该 Core 并纳管新 Core
会同时改变收件公钥、epoch 和 key id。仍持有旧值的探针会继续产出新 Core 视为
"已被取代"而跳过的批次——在逐台手工改写 `config.json` 之前，工作区一直没有
数据。

因此纳管时还会把 **control token** 写入 `credential.json`，把 `control_url`
写入 `config.json`。两者齐备时，探针最多每 `core_key_refresh_seconds`
（默认 300 秒）向 Control API 查询一次当前 Core 密钥，因此一次轮换大约 5 分钟
内被感知。返回值与本地不同时，探针原子改写 `config.json`、保持 mode 0600，
并从该轮次起改用新密钥加密。`enroll` 摘要里的 `"auto_follow"` 表明这对配置
是否已下发。

这个答案只来自经 TLS、携带设备自身 token 的 Control API，绝不来自 relay。
relay 被刻意设计成零知识存储；如果它能下发"新的 core public key"，一个被攻陷
的 relay 就能把后续全部密文改投到自己掌握的密钥上。

自动跟随永远不会让探针停摆。轮询失败、Control API 不可达、工作区暂时没有 Core
（`409 no_active_core`）、设备已被吊销（`403 device_revoked`，随后退避 1 小时）
——这些都保持当前配置不变，本轮次照常继续。

已经排在 outbox 里的批次是用旧 Core 密钥封装的，它们原样保留：relay 只接受
恰好等于 `last_sequence + 1` 的生产者序号，丢弃或重新编号待发批次会永久卡死
整条流。这些批次照常上传、由新 Core 跳过；而它们背后规范化后的事实会被重新
入队、用新密钥重发——这同时把新 Core 本来无法解密的历史数据也补齐了。

这两个字段都是可选的。在该能力上线之前纳管的探针行为完全不变，只是不会自动
跟随轮换，直到运维补上控制面签发的 token 并重启服务。

随仓库提供的 systemd 单元为此加了 `ReadWritePaths=/etc/vibebar-probe`。
`ProtectSystem=strict` 会把 `/etc` 挂成只读，`ConfigurationDirectory=` 并不能
解除该限制；缺少这条例外时改写会失败，探针仍旧使用被吊销的密钥——虽有日志，
但数据依然是空的。若自行修改单元文件，请保留该路径可写。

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

## 许可证

VibeBar Probe 与 Vibe Bar 一致，采用 [AGPL-3.0-only](LICENSE) 许可证。

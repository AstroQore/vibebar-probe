# VibeBar Probe

`vibebar-probe` 是 [Vibe Bar](https://github.com/AstroQore/vibe-bar) 的远端探针。
它是普通守护进程，不是 AI agent：在产生 CLI 日志的机器上解析 token 元数据，
只向 Vibe Bar 主机回报经过规范化、去内容化并加密的用量事实。

> 从 `0.3.0` 起，新探针通过设备同步 v2 以 writer 身份加入工作区。
> 已纳管的 v1 探针可以继续运行，直到迁移。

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
gh release download v0.3.2 --repo AstroQore/vibebar-probe \
  --pattern 'vibebar-probe-0.3.2-linux-x86_64.tar.gz*'
sha256sum -c vibebar-probe-0.3.2-linux-x86_64.tar.gz.sha256
tar -xzf vibebar-probe-0.3.2-linux-x86_64.tar.gz
cd vibebar-probe-0.3.2-linux-x86_64
sudo ./install.sh                  # 默认观察 /root
# 或：sudo ./install.sh --observe-user example
```

安装器不开放任何端口。程序以不可变版本安装在
`/opt/vibebar-probe/releases/`，`current` 软链原子切换；配置与状态始终独立存放
在 `/etc/vibebar-probe` 和 `/var/lib/vibebar-probe`。

在已加入 v2 的 Mac 上创建配对码。在探针机器上运行下面的命令，将码粘贴到
私密提示中，核对双方的六位校验数后在 Mac 上批准 writer：

```sh
sudo /opt/vibebar-probe/current/vibebar-probe join --name "Build server"
# 若安装时指定 --observe-user example，且其 home 为 /home/example：
# sudo /opt/vibebar-probe/current/vibebar-probe join --name "Build server" --home-directory /home/example
sudo systemctl enable --now vibebar-probe.service
sudo systemctl status --no-pager vibebar-probe.service
sudo /opt/vibebar-probe/current/vibebar-probe status
```

### 更新与回滚

0.3.2 启动后仍会先全量扫描一次，后续改为增量扫描：未变化的文件只检查元数据，
有追加内容的文件只解析新增部分。单轮扫描超过轮询间隔后仍会休眠，常驻内存受控，
线上载荷与 v1 序号规则保持不变。

同样下载并校验新版本，解压后直接执行发布包内的更新脚本：

```sh
sudo ./vibebar-probe-<version>-linux-x86_64/update.sh
```

直接执行包内的 `update.sh` 可确保新版本附带的 unit 与 drop-in 迁移在首次升级时即
生效。安装此版本后，`/usr/local/sbin/vibebar-probe-update --bundle DIR` 也会在校验
`SHA256SUMS` 后转交执行 `DIR` 内的 `update.sh`。

更新器会校验二进制、执行离线自检、停止活跃 Probe 服务、备份
`/var/lib/vibebar-probe`、原子切换 `current`，并确认服务保持运行；失败时自动切回
上个版本。纳管凭据和持久化 outbox 不会被更新流程修改。

旧的 `0.1.x` 源码/virtualenv 安装还没有内置更新器。首次升级请运行一次 `0.3.0`
安装器，把它迁移到不可变二进制目录；原有纳管配置、身份、状态和待发 outbox 都会
保留。迁移只会删除可识别的旧 Python `ExecStart`/`PYTHONPATH` 覆盖，并保留其他
systemd 设置；遇到不完整或未知覆盖时会拒绝迁移并回滚，交由管理员检查。

### v1 原地升级行为

升级后，仍在运行 v1 的探针可能补报此前整个扫描失败时遗漏的用量。超长模型名和
服务档位会截断到 128 和 64 字符；AntiGravity 跳过非二进制行，并保留可读数据库的
用量。不完整的替换数据库不会推进来源代数。部分扫描使用兼容的 `error` 状态，
受影响文件数见 `incomplete_sources`。新增或更正的用量走新批次序号，已有 outbox
密文保持原样。

## 本地测试

```sh
python3 -m venv .venv
.venv/bin/pip install -e .
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

守护进程不开放入站端口。`run-once` 执行一次扫描和上传，`run` 还会发布
设备心跳并重试待发提交。

## 加入与迁移

参见 [设备同步 v2](docs/PROTOCOL-V2.md)，包含自建 Relay、迁移、状态和用量限制。
v1 已冻结，在已纳管机器上继续使用原配置与 outbox。

探针会预告未来的 UTC 整点，并在宽限期内继续发送 v1 用量，以补齐晚写入的记录。v1 已不可用时，可用 `migrate --from-hour` 指定整点；若选择过去的小时，命令会先检查本地日志。

v1 和 v2 都读取 AntiGravity 相对时间和逐请求缓存量。v1 会用新批次补传恢复的用量，并用同一事件键更正旧值。Grok 的上下文总量不会进入 v2；Grok、Claude 和 Codex 的 v1 解析规则保持原样。部分文件未读成功时可查看 `incomplete_sources`。

### 升级服务内存上限

新版默认和具名实例单元均设置 `MemoryMax=512M`。随包更新器会覆盖两个主单元、
重新加载 systemd 并重启活跃实例。主单元的本地编辑仅保留在
`/opt/vibebar-probe/backups/units-*` 中，回滚会恢复旧单元。请把本地设置放在
`*.service.d/` 的 drop-in 中；升级保留这些文件，但会迁移已识别的旧 runtime
设置。drop-in 中的 `MemoryMax=256M` 仍会覆盖 512M，父 slice 的限制也继续生效。

### 来源排障

AntiGravity 可从只读挂载读取已关闭的 WAL 数据库，来源目录不会生成 SQLite
旁文件。发现非空 WAL 时，探针在状态目录内创建私有副本，读完清理。库无法读取
或复制期间发生变化时，查看 `incomplete_sources`，上一轮用量会保留。

Grok、Codex 和 Claude 的超长行会先检查用量标记。没有用量标记的行跳过并计入
`oversized_non_usage`，来源仍可完整。可能承载用量的行按 16 MiB 上限解析；
候选行超限、文件无法读取或行尾尚未写完时标为不完整。单条损坏的完整行计入
`events_skipped`，后续行继续读取。v1 对不超过 8 MiB 的行沿用完整 JSON 解析，
以保留旧版计数结果。较大的 v1 行及 v2 大行使用有界字段提取；Grok 辅助时间线、
模型元数据的读取上限为 1 MiB。

`quarantined_rows` 按来源显示隔离行数。同一文件身份、字节偏移和行长连续三次
处理中断后才隔离该行，正常停止不计。调查原因后，请先停探针，再删除该 profile 的
`probe.sqlite3.scan-guard` 来重试这些行。

## 多工作区

一台机器可以同时加入多个工作区。每个 `--profile` 都是一次独立纳管，拥有各自的
身份密钥、配置、凭据、事实账本、outbox 和 systemd 实例，不同工作区看到的探针身份
互不相同。

```sh
sudo /opt/vibebar-probe/current/vibebar-probe join --profile team2 --name "Build server"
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
- [设备同步 v2](docs/PROTOCOL-V2.md)
- [已冻结的 v1 协议](docs/PROTOCOL-V1.md)
- [安全与隐私](docs/SECURITY.md)
- [独立仓库决策](docs/ADR-0001-SEPARATE-REPOSITORY.md)

## 明确不做

- 探针不是 AI agent，绝不调用模型。
- 不上传、复制或复用 provider 凭据。
- 不把单机 token 活动误称为账号级订阅额度用量。
- 不在被采集机器上暴露 SSH 或入站 HTTP 端口。

## 许可证

VibeBar Probe 与 Vibe Bar 一致，采用 [AGPL-3.0-only](LICENSE) 许可证。

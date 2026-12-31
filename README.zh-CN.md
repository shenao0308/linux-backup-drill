# linux-backup-drill

[English](README.md) | **简体中文**

![CI](https://github.com/shenao0308/linux-backup-drill/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.12%20stdlib%20only-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**云端零私钥的 3-2-1 加密 Linux 备份与隔离环境自动恢复演练工具包。**

本项目经过真实生产环境实测验证，将脆弱的单机 cron 打包脚本升级为端到端加密、多云 3-2-1 灾备流水线：集成最小权限 `rrsync` 传输、跨云解耦重试与可观测性指标，并通过隔离 Docker 恢复演练对临时 PostgreSQL 与 SQLite 数据库执行实导校验，产出真实可复现的 **RTO / RPO**。

> 本仓库中的所有主机名、IP 地址、路径与标识符均已脱敏（采用 RFC 5737 文档示例网段）。Git 历史中不包含任何密钥、密码、令牌或个人信息。

---

## 为什么做这个项目？（解决的 5 个真实生产隐患）

| # | 传统备份反模式 | 潜在故障风险 | 本项目方案 |
| :---: | :--- | :--- | :--- |
| 1 | `tar ... 2>/dev/null \|\| true` | 归档静默截断或失败仍报告成功，并覆盖可用旧包 | `tar_strict()` 仅允许 GNU `tar` 返回 `0`/`1`，`>= 2` 立即失败退出 |
| 2 | 直接用 `tar` 打包运行中的 SQLite | WAL 写入期间快照撕裂，导致库文件静默损坏 | 在线 `sqlite3.Connection.backup()` + `PRAGMA integrity_check` 与 `pg_dump -Fc` + `pg_restore --list` |
| 3 | 明文归档包含 `.env` 与私钥 | 宿主机或磁盘被攻破即全量泄露敏感凭据 | GPG 非对称加密，**全部云端节点仅保留公钥、不留私钥** |
| 4 | 单机或同地域存储 | 单机损坏或区域灾难同时摧毁生产与备份 | 同云跨可用区副本 + 跨云跨地域副本 + 离线物理冷备 |
| 5 | 缺乏监控与恢复验证 | “薛定谔的备份”，直到真正故障时才发现无法恢复 | 原子写入 Prometheus textfile 指标 + 隔离 Docker 恢复演练与真库实导 |

---

## 3-2-1 总体架构

```mermaid
flowchart LR
    subgraph Primary["主节点 (云 A, 地域 1, 可用区 1)"]
        DB["在线一致热备\nPostgreSQL (pg_dump -Fc)\nSQLite backup() API\n关键数据卷与宿主配置"]
        MAN["manifest.json\n(逐文件字节数 + SHA256)"]
        GPG["GPG 公钥加密\n(主机零私钥)"]
        PROM["原子导出 textfile 指标\nbackup.prom"]
        DB --> MAN --> GPG --> PROM
    end

    subgraph Replica2["副本 2 (云 A, 地域 1, 可用区 2)"]
        WO2["backup-rx: rrsync -wo -no-del\n自治 14 天清理 cron"]
    end

    subgraph Replica3["副本 3 (云 B, 跨地域/跨国)"]
        WO3["backup-rx: rrsync -wo -no-del\n自治 14 天清理 cron"]
    end

    subgraph Offline["隔离演练端 (离线物理介质)"]
        KEY["GPG 私钥\n(仅离线持有, ACL 隔离)"]
        COLD["离线物理冷备\n(滚动保留最新 N 份密文)"]
        DRILL["隔离 Docker 恢复演练\nSHA256 -> GPG 解密 -> 清单\nSQLite 校验 + 临时 PG 实导"]
        RPT["JSON / Markdown 报告\n(真实 RTO / RPO + 清理确认)"]
        KEY --> DRILL
        COLD --> DRILL --> RPT
    end

    GPG -->|"rsync over SSH\n(固定 Host Key, 必选)"| WO2
    GPG -->|"rsync over SSH\n(解耦超时/重试)"| WO3
    WO3 -->|"独立只读密钥\n(rrsync -ro)"| COLD
```

---

## 隔离恢复演练流程

```mermaid
flowchart TD
    A["通过 rrsync -ro 拉取最新密文\n(或指定本地归档 / --mock)"] --> B["校验外层 .sha256"]
    B --> C["在临时 0700 目录中\n加载离线 GPG 私钥解密"]
    C --> D["安全解包 tar\n(拦截 .., 绝对路径, 软/硬链接)"]
    D --> E["核验 manifest.json\n(逐文件字节数 + SHA256)"]
    E --> F["SQLite PRAGMA integrity_check\n与表/行数统计"]
    E --> G["临时 Postgres 容器 (--internal 隔离网)\npg_restore 实导与表统计"]
    F --> H["计算实测 RTO / RPO\n生成 JSON 与 Markdown 报告"]
    G --> H
    H --> I["finally: 无条件清理临时明文,\n销毁临时 PG 容器与隔离网络"]
```

---

## 核心设计决策

- **全部云端节点零私钥**：主节点、同云跨可用区节点、跨云节点均不保存 GPG 私钥。即使任一（乃至全部）云节点失陷，攻击者也无法解密历史备份。
- **推送与拉取 SSH 密钥彻底分离**：推送密钥强制 `restrict,command="/usr/bin/rrsync -wo -no-del <DIR>"`（只写防删，禁读、禁删、禁 Shell）；演练拉取使用完全独立的密钥并强制 `restrict,command="/usr/bin/rrsync -ro <DIR>"`（只读，禁写、禁删、禁 Shell）。
- **接收端自治保留策略**：因发送端被限制为只写防删，每个备节点由本地独立的 `backup-rx` cron 任务自动清理超过 14 天的历史密文。
- **跨云传输解耦与独立可观测性**：跨洲际链路存在抖动与限速；副本 3 采用独立超时、重试（`--partial`）和 Prometheus 指标（`backup_cross_cloud_push_success`、`backup_cross_cloud_last_success_timestamp_seconds`），避免广域网波动拖垮必选的同云跨可用区副本。
- **纯 Python 3 标准库演练器**：`scripts/restore_drill.py` 零第三方运行时依赖，审计成本低，便于构建精简 Alpine 演练镜像。
- **安全解包与明文清理保障**：在 tar 解包与 `manifest.json` 校验中拦截 `..`、绝对路径、符号链接、硬链接和设备节点；无论演练成功或异常，都在 `finally` 块中彻底清除解密明文。

---

## 实测生产指标（已脱敏）

基于真实 `~183.5 MiB`（`192,464,743` 字节）加密归档实测，内含 1 份 PostgreSQL 自定义归档、2 份 SQLite 在线热备、关键容器数据卷及宿主/服务配置：

| 阶段 / 指标 | 实测结果 |
| :--- | :--- |
| 本地 Dump + 热备 + 清单 + GPG 公钥加密 | **19 秒**（`192,464,743` 字节） |
| 副本 2 推送（同云跨可用区） | **8 秒**（`22.6 MB/s`） |
| 副本 3 推送（跨云跨太平洋） | **185 秒**（`1.04 MB/s`） |
| `backup.sh` 全链路总耗时 | **212 秒**（`exit_code=0`，暂存目录为空） |
| 国内只读回源拉取（副本 3 → 离线演练端） | **559 秒**（`344 KB/s`，较海外直拉 ~60 KB/s 提速约 6×） |
| **演练 RTO（解密 + 校验 + PG/SQLite 实导）** | **`7.72 秒`**（含国内回源拉取端到端约 **`9 分 27 秒`**） |
| **演练 RPO（距本次验证快照时间）** | **`1,243 秒`（`0.35 小时`）**；每日定时调度理论最大 RPO：**`24 小时`** |
| 外层 SHA256 与内层 `manifest.json` | `OK`（`7/7` 个文件校验一致） |
| PostgreSQL 临时容器实导（PG 15） | `ok`（`889` 条 TOC，`93` 张 public 表，`35` 张非空表） |
| SQLite #1 `PRAGMA integrity_check` | `ok`（`25` 张表，`20.8 MiB`） |
| SQLite #2 `PRAGMA integrity_check` | `ok`（`9` 张表，`784 KiB`） |
| 明文与临时容器清理验证 | 已确认（`plaintext_cleaned: true`，临时 PG 容器与隔离网络已销毁） |

---

## 12 项安全反测矩阵

验证阶段对全部受限凭据逐项执行了主动越权攻击测试：

| 目标节点与凭据角色 | Shell（`ssh id`） | 读取 / 拉取 | 写入 / 推送 | 删除（`rsync` 删除参数） |
| :--- | :---: | :---: | :---: | :---: |
| 跨可用区备节点 — 推送密钥（`-wo -no-del`） | 拒绝（`rc=1`） | 拒绝（`rc=12`） | 允许 | 拒绝（`rc=12`） |
| 跨可用区备节点 — 演练密钥（`-ro`） | 拒绝（`rc=1`） | 允许 | 拒绝（`rc=12`） | 拒绝（`rc=12`） |
| 跨云备节点 — 推送密钥（`-wo -no-del`） | 拒绝（`rc=1`） | 拒绝（`rc=12`） | 允许 | 拒绝（`rc=12`） |
| 跨云备节点 — 演练密钥（`-ro`） | 拒绝（`rc=1`） | 允许 | 拒绝（`rc=12`） | 拒绝（`rc=12`） |

此外，**全部 3 台云端节点均已核实无任何 GPG 私钥**（主节点与跨可用区节点解密失败退出；跨云节点未安装 `gpg`）。

---

## 仓库目录结构

```text
linux-backup-drill/
├── .github/workflows/ci.yml      # bash -n、shellcheck、单元测试与 mock 恢复演练
├── config/
│   ├── backup.conf.example       # 非机密运行配置模板
│   ├── backup-rx-prune.cron      # 接收端自治 14 天清理 cron
│   └── prometheus-alerts.yml     # 跨可用区（26h）与跨云（50h）告警规则
├── docker/
│   └── Dockerfile.drill          # 精简 Alpine 演练镜像（gnupg、rsync、pg15-client、sqlite）
├── scripts/
│   ├── backup.sh                 # v2.1 3-2-1 加密备份 + Prometheus 指标 + 可选 S3/R2 钩子
│   ├── setup-receiver.sh         # 幂等配置受限 backup-rx 账户（rrsync -wo -no-del 与可选 -ro）
│   ├── restore_drill.py          # 纯标准库校验与 RTO/RPO 报告器（--mock / --archive / --pull-ro）
│   └── restore-drill.sh          # 隔离 Docker 演练封装（自动拉起临时 Postgres 容器）
└── tests/
    ├── test_restore_drill.py     # 完整性、篡改、路径穿越、RPO、冷备轮转与 mock 端到端测试
    └── test_backup_metrics.py    # 脚本安全契约、bash -n、告警覆盖与机密防泄露检测
```

---

## 快速开始

### 1. 运行单元测试与无密钥 Mock 演练（本地或 CI）

```bash
python -m unittest discover -s tests -v
python scripts/restore_drill.py --mock \
  --report-json /tmp/mock-report.json \
  --report-md /tmp/mock-report.md
```

### 2. 初始化受限接收端节点

```bash
sudo bash scripts/setup-receiver.sh \
  --user backup-rx \
  --dir /srv/backups/primary-node \
  --push-pubkey /path/to/push.pub \
  --ro-pubkey /path/to/drill-ro.pub \
  --retain-days 14
```

### 3. 配置并运行主节点 3-2-1 加密备份

```bash
sudo cp config/backup.conf.example /etc/server-backup/backup.conf
# 编辑目标地址、密钥路径、数据库容器/路径与固定 known_hosts
sudo bash scripts/backup.sh
```

### 4. 运行带临时 PostgreSQL 实导的隔离恢复演练

```bash
bash scripts/restore-drill.sh --archive \
  /path/to/cold-backups/primary-node-YYYYMMDDTHHMMSSZ.tar.gpg \
  /path/to/offline/backup-gpg-private.asc \
  --report-json /path/to/report.json \
  --report-md /path/to/report.md
```

### 5. 导出的 Prometheus 指标（`backup.prom`）

- `backup_last_run_timestamp_seconds` / `backup_last_success_timestamp_seconds`
- `backup_last_duration_seconds` / `backup_last_size_bytes` / `backup_exit_code`
- `backup_offsite_push_success` / `backup_offsite_duration_seconds`
- `backup_cross_cloud_push_success` / `backup_cross_cloud_duration_seconds` / `backup_cross_cloud_last_success_timestamp_seconds`

开箱即用的告警规则见 [config/prometheus-alerts.yml](config/prometheus-alerts.yml)（跨可用区 > 26h `critical`，跨云 > 50h `warning`）。

---

## 真实踩坑与排障记录

1. **`/usr/sbin/nologin` 会阻断 `authorized_keys` 强制命令**：`sshd` 执行 `command="..."` 时仍会经由用户的登录 Shell 调用。方案：将该账户 Shell 设为 `/bin/sh`，同时使用 `restrict,command="/usr/bin/rrsync ..."` 与 `passwd -l` 锁定密码。
2. **`rrsync` 默认禁用 `--protect-args`（`-s`）**：在 Ubuntu 22.04+ 与 Debian 13 上，服务端默认拒绝 `-s`。方案：归档名严格限定为 ASCII 字符并移除 `-s`。
3. **通过 `bash -s` 管道执行脚本时 `ssh`/`rsync` 吞掉标准输入**：非交互脚本中未加 `-n` 或 `</dev/null` 的内层 SSH 会消耗后续脚本内容。方案：统一显式添加 `-n` 或 `</dev/null`。
4. **降权 `su-exec` 后进程替换 `--pwfile=<(...)` 权限被拒**：子进程切换为 `postgres` 后无法读取 root 的匿名管道描述符。方案：写入属主 `postgres`、权限 `400` 的临时文件，初始化后立即删除。
5. **Windows 挂载进 Docker 的 SSH 私钥显示为 `0777`**：OpenSSH 会拒绝权限过宽的私钥。方案：在临时 `--rm` 容器内复制私钥至 `/tmp` 并 `chmod 600`，容器退出即销毁。
6. **海外直拉 vs 国内异云回源速率差异显著**：从海外备节点直拉 `183.5 MiB` 约 `60 KB/s`（预估 ~53 分钟），而从国内异云副本拉取达 `344 KB/s`（约 `9.3` 分钟，提速约 6×）。

---

## 诚实边界与后续规划

- **离线私钥口令保护**：当前离线 GPG 私钥靠本机文件系统 ACL 保护，建议后续补加高强度口令，并在 U 盘或密码管理器留存离线副本。
- **对象存储不可变锁（可选）**：`scripts/backup.sh` 已预留 `S3_ENABLED=1` 的 `rclone` 钩子，可随时接入支持对象锁的 S3 / Cloudflare R2 存储桶。
- **备节点宿主机基线加固**：备节点系统防火墙（UFW）与内核补丁更新已纳入配套的 Ansible 安全基线项目中统一治理。

---

## 许可证

[MIT](LICENSE)

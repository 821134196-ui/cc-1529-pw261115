# mtls-rotation-lab

本机回环（loopback）上的**真实双向 TLS（mTLS）证书轮换实验环境 + 可复用运维轮换程序**。

这里没有模拟 TLS：PKI 由真实 `openssl` 生成（两代独立 CA、20 张证书、三套信任束），
目标服务是基于 Python 标准库 `ssl` 的真实 HTTPS/mTLS 服务，所有探针都完成真实的
TCP → TLS 握手 → HTTP 请求，并由**客户端分类器、服务端握手事件日志、独立
`openssl s_client` 轨迹**三方交叉印证失败发生在握手的哪一步、当时哪些客户端仍可服务。

实验围绕一个真实运维困境展开：

- 客户端上线顺序不均：有的**先换证书**（新证书 + 旧信任），有的**先收到信任配置**（旧证书 + 新/双信任）；
- 应用配置/证书重载可能**失败**，但已建立的旧连接仍在服务；
- 需要用**实际目标连接返回的证书版本报告**推进轮换，而不是只看配置推送记录；
- 对比两种策略：**A 先扩大信任集合（dual trust 全局窗口）** 与 **B 分组退流切换（双目标并行 + 逐组 drain）**；
- 回答核心问题：**何时才能删除旧信任**，以及如何避免晚到/恢复节点被重新中断。

> 本次演练的 canonical 结果见 [`docs/DRILL-REPORT.md`](docs/DRILL-REPORT.md)；
> 可照做的运维程序见 [`docs/RUNBOOK.md`](docs/RUNBOOK.md)。

## 环境要求

- Linux（WSL2 实测），`openssl` 3.0.x（实测 OpenSSL 3.0.22）
- Python 3.11（实测 3.11.2；仅用标准库，**无需 pip 安装任何依赖**）
- 全部监听 `127.0.0.1` 高位临时端口；不访问网络、不下载任何东西

## 30 秒快速开始

```bash
cd /workspace/mtls-rotation-lab

# 生成两代 PKI 与 8 个节点的物料，然后依次跑策略 A、策略 B 两套演练
./bin/labctl run-all

# 终端末尾会打印两个报告路径，例如：
#   state/runs/drill-a-20261208-044117/report.md
#   state/runs/drill-b-20261208-044134/report.md
```

`run-all` 退出码为 0 即两套演练的全部断言通过。每套演练约 10–20 秒（不含 PKI 生成），
完整运行约 1 分钟。报告目录内含：

```
state/runs/drill-a-<时间戳>/
├── report.md / report.json      # 人读 / 机读完整报告（时间线、7 个事故矩阵、门禁、会话轨迹、指标）
├── evidence/
│   ├── A-INC01-*.openssl-sclient.txt   # 每个事故的独立 OpenSSL 取证（TLS1.2，含 alert/verify 码）
│   ├── A-INC02-* ...
│   └── server-A-events.json             # 目标服务端事件流（含每次握手失败的 verify code）
└── sessions/A-sess-*.jsonl             # 长连接 worker 的逐秒事件（conn_id / 代际轨迹）
```

只想重新跑某一套：

```bash
./bin/labctl drill-a     # 策略 A：先扩大信任集合
./bin/labctl drill-b     # 策略 B：分组退流切换
```

## 手动操作原语（运维程序的命令面）

```bash
# 1) 只建 PKI（幂等，会重建 state/pki 与 state/nodes）
./bin/labctl init

# 2) 起一个常驻目标（前台，Ctrl-C 停止）
./bin/labctl serve --profile a     --port 19443   # 单目标：server-old + 旧客户端信任，可 /admin/reload
./bin/labctl serve --profile new   --port 19444   # 新代际目标：server-new + 新客户端信任

# 3) 一次真实 mTLS 探针（输出分类后的 JSON；成功 rc=0，握手失败 rc=3，用法错误 rc=2）
./bin/labctl probe --url https://127.0.0.1:19444 \
    --material-dir state/nodes/c01 --node c01

# 4) 原子下发物料（轮换程序的“配置/证书投递通道”在本实验中的等价物）
./bin/labctl push --node c01 --cert-gen new --trust-set dual
./bin/labctl push --node c07 --material-dir /tmp/staging-c07 --cert-gen old --trust-set old

# 5) 证据驱动的旧信任删除门禁：对 8 个身份逐个发起真实 v2 探针并裁决
./bin/labctl gate --url https://127.0.0.1:19444
./bin/labctl gate --url https://127.0.0.1:19444 --legacy-open c01 c03   # 有未退流 v1 长连接 → HOLD

# 6) 持久 keep-alive 会话 worker（模拟业务长连接；SIGTERM 优雅退流，JSONL 记录）
./bin/labctl session --node c01 --material-dir state/nodes/c01 \
    --url https://127.0.0.1:19443 --out /tmp/c01.jsonl --duration 600 --interval 1

# 7) 独立 OpenSSL 取证（TLS1.2 让客户端证书被拒的 alert 明确落在握手内）
openssl s_client -connect 127.0.0.1:19444 -servername mtls-lab-target.local \
    -tls1_2 -verify_return_error -showcerts \
    -cert state/nodes/c01/cert.pem -key state/nodes/c01/key.pem \
    -CAfile state/pki/trust/client-server-old.pem
```

目标的管理接口（`serve` 与演练内目标同一套代码）：

```bash
curl -sk https://127.0.0.1:19443/admin/state            # 当前代际、证书摘要、事件尾
curl -sk https://127.0.0.1:19443/v1/whoami \
     --cert state/nodes/c01/cert.pem --key state/nodes/c01/key.pem \
     --cacert state/pki/trust/client-server-dual.pem    # 服务器/对端证书版本报告
# validate-first 重载：失败返回 HTTP 400 + stage，旧上下文与旧连接不动
curl -sk -X POST https://127.0.0.1:19443/admin/reload \
  -H 'Content-Type: application/json' \
  -d '{"cert":"state/pki/server/new/server.crt.pem",
       "key":"state/pki/server/new/server.key.pem",
       "trust":"state/pki/trust/server-client-dual.pem",
       "app_config_path":"state/fault/app-v2.json"}'
```

## PKI 与身份模型（确定性，可复现）

| 角色 | 身份 | 序列号（十进制 / 十六进制） | 签发者 |
|---|---|---|---|
| 旧根 CA v1 | `ca-old` / `Lab Rotation Old CA (v1)` | 110001 / `01ADB1` | 自签 |
| 新根 CA v2 | `ca-new` / `Lab Rotation New CA (v2)` | 220001 / `035B61` | 自签 |
| 服务器 v1 | `server-old`，CN=`mtls-lab-target.local`，SAN=DNS+127.0.0.1 | 110101 / `01AE15` | ca-old |
| 服务器 v2 | `server-new`，同名 SAN（同 CN 便于客户端 hostname 校验） | 220101 / `035BC5` | ca-new |
| 客户端 c01–c08 | 每节点各一张 old / new 证书 | old `110201..110208` → `01AE79..01AE80`；new `220201..220208` → `035C29..035C30` | 对应代际 CA |

分组（写入 `state/pki/manifest.json`，证书 DN 不带 group 属性）：

- `g-canary`：c01、c02
- `g-core`：c03、c04、c05、c06
- `g-late`：c07、c08（演练中的晚到/冻结节点）

信任束（PEM 拼接，位于 `state/pki/trust/`）：

- 服务器信任客户端 CA：`server-client-old.pem`（仅 ca-old）、`server-client-dual.pem`（ca-old+ca-new）、`server-client-new.pem`（仅 ca-new）
- 客户端信任服务器 CA：`client-server-old.pem`、`client-server-dual.pem`、`client-server-new.pem`

另含一张**故意损坏**的 `state/pki/server/new/server-badkey.key.pem`（与 server-new 证书不匹配），
用于重载故障注入。`state/recovery/c07-full-stale/` 与 `c08-trust-expanded/` 保存两类晚到节点的冻结物料快照。

## 代码布局

```
mtls-rotation-lab/
├── bin/labctl                  # 运维 CLI 入口（init/serve/probe/push/gate/session/drill-a/drill-b/run-all）
├── scripts/run-all-drills.sh   # 等价于 ./bin/labctl run-all
├── rotlab/
│   ├── pki_init.sh             # 确定性 PKI 构建（openssl）
│   ├── pki_manifest.py         # 读取证书序列号/指纹/SAN，生成 manifest.json
│   ├── certutil.py             # PEM/证书摘要、manifest 索引、对端证书代际富化
│   ├── probe.py                # 真实探针 + 握手步骤分类器（step 1/4/7/8/9）+ 中文处置建议
│   ├── server.py               # 可热重载 mTLS 目标：validate-before-swap、/v1/whoami 版本报告、事件流
│   ├── session_worker.py       # 单连接 keep-alive 长连接 worker（上下文只加载一次，JSONL 事件）
│   ├── labops.py               # 环境/路径、原子推送、OpenSSL 取证、会话句柄、删除门禁裁决
│   ├── orchestrator.py         # 策略 A / B 两套演练编排（断言、矩阵、事故、门禁）
│   └── report.py               # report.json / report.md 渲染
├── docs/
│   ├── RUNBOOK.md              # 运维轮换程序手册（SOP、步骤决策表、门禁判据、回滚）
│   └── DRILL-REPORT.md         # 本次 canonical 演练的实测对比报告
└── state/                      # 运行产物（PKI、节点物料、runs/ 报告；已被 .gitignore 忽略，可随时重建）
```

## 设计要点（与任务要求逐条对应）

1. **真实双向认证**：真实 CA/证书/密钥、真实 TLS 1.2/1.3 握手、`CERT_REQUIRED` + hostname 校验；
   失败分类同时保留 Python 的 `verify_code`/TLS alert 与 OpenSSL 原始错误。
2. **异构顺序**：矩阵中显式构造“证书先换 / 信任先到 / 完全冻结 / 信任扩大后离线”四类节点态。
3. **重载失败不影响旧连接**：重载走“先构建新 `SSLContext` + 解析应用配置 → 再原子替换”；
   失败返回 400 并保留旧 generation；长连接 worker 复用同一 `conn_id`，轨迹可证。
4. **证据驱动推进**：`/v1/whoami` 回显 `server_presented.generation` 与 `peer.generation`
   （后者取自 `getpeercert()` 实测对端证书），门禁只认真实成功连接。
5. **两策略对比 + 删除判据**：A 单目标 dual-trust 窗口；B 双目标并行 + 分组 drain；
   门禁三态 `REMOVE_OLD_TRUST / HOLD_UNTIL_NODES_CATCH_UP / DO_NOT_REMOVE`，
   并含过早删除的负面对照与回滚/追赶流程。

## 说明与边界

- 所有证书与私钥仅用于本机实验，CA 为测试根，**不得**用于任何真实系统。
- “物料推送”用本机原子文件拷贝充当配置投递通道；在真实环境中替换为配置下发/证书管理系统即可，
  握手、分类、门禁与报告逻辑与通道无关。
- 端口为运行时随机高位端口（报告与证据文件头记录实际命令和端口）；如需固定端口用 `serve --port`。

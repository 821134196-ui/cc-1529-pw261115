# 轮换演练实测报告（DRILL REPORT）

- 日期：2026-12-08（本机时间）
- 环境：Python 3.11.2（仅标准库）+ OpenSSL 3.0.22，Linux/WSL2，全部流量 loopback
- Canonical 运行（由当前交付源码一次性 `run-all` 产生，退出码 0，日志无 Traceback）：
  - 策略 A：`state/runs/drill-a-20261208-044117/`（演练主体计时 17.7 s）
  - 策略 B：`state/runs/drill-b-20261208-044134/`（11.8 s）
- 复现：

  ```bash
  cd /workspace/mtls-rotation-lab
  rm -rf state/runs
  ./bin/labctl run-all        # 自动 init PKI → drill-a → drill-b；RUN_ALL_RC=0
  ```

  重跑会生成新时间戳目录（密钥/conn_id/端口随机，证书序列号与代际固定）；本报告所有数字、
  conn_id、端口与证据文件名均取自上面两个 canonical 目录。

> 报告中的 `failed` 探针**全部是演练主动构造的故障态/顺序探针或收缩后负向对照**，
> 每一条都被分类器正确定位、并由矩阵断言与（多数）独立 OpenSSL 轨迹佐证；
> 两套演练的脚本断言全部通过、进程退出码为 0。

---

## 1. 总览

| 指标 | 策略 A：先扩大信任集合 | 策略 B：分组退流切换 |
|---|---|---|
| 拓扑 | 单目标 `target-A`，端口 `44557`，可 `/admin/reload` 热重载 | 双目标并行：old `127.0.0.1:44221`（server-old + old 客户端信任）、new `127.0.0.1:45235`（server-new + new 客户端信任） |
| 真实探针数 | 77（成功 68 / 故障态 9） | 59（成功 52 / 故障态 7） |
| 失败步骤分布 | step 7 服务器校验客户端 = 5；step 4 客户端校验服务器 = 4 | step 4 = 3；step 7 = 3；step 1 TCP = 1 |
| 正式事故（含全舰队矩阵 + OpenSSL 取证） | 4（`A-INC01..04`） | 3（`B-INC01..03`） |
| 门禁裁决序列 | `DO_NOT_REMOVE` → `HOLD_UNTIL_NODES_CATCH_UP` → `REMOVE_OLD_TRUST` | `REMOVE_OLD_TRUST`（B3 一次通过） |
| 长连接会话证据 | 5 个 worker，全部 0 失败，每个仅 1 个 conn_id | 3 个组代表 worker，全部 0 失败，每个仅 1 个 conn_id，随组 drain 停止 |
| 重载故障注入 | 2 次（坏 JSON、cert/key 不匹配），均 HTTP 400 被拒，旧连接存活 | 1 次（new 目标坏应用 JSON），HTTP 400，不影响在服连接 |

三方证据交叉：每条事故都有 ① Python 探针分类（步骤号 + alert/verify code）、
② 目标 `evidence/server-*-events.json` 的服务端 `handshake_failure`（`direction=server-local`）、
③ `evidence/*.openssl-sclient.txt` 的 TLS 1.2 独立轨迹（本批所有事故证据 `returncode=1`，
并解析出 `alert_number=48/unknown_ca` 或 `client_verify_code=19` 或 `connect_refused`）。

---

## 2. 核心结论（直接回答任务）

1. **两种策略都能在真实 mTLS 上完成两代证书轮换**，且都由“实际目标连接 + 证书版本报告”驱动：
   服务器在 `/v1/whoami`、`/v1/ping` 中回显当前出示证书代际 `server_presented.generation`
   与实测对端客户端证书代际 `peer.generation`（`getpeercert()`），门禁只认真实的双 v2 成功。
2. **每个失败都能精确定位到握手步骤，并给出当时仍可服务的客户端范围**（见第 3 节七起事故矩阵）。
   - 步骤 4（客户端校验服务器链）失败 = 客户端信任束缺新 CA（code 19/20）；
   - 步骤 7（服务器校验客户端链）失败 = 服务器信任束缺旧/新客户端 CA，客户端收到 alert 48 `unknown_ca`；
   - 步骤 1 = 目标端口已关闭/不可达（退役后的预期现象）。
3. **应用重载失败不影响旧连接**：两次 validate 失败都把 generation 留在 2，
   而 A0 建立的长连接以**同一个 conn_id** 持续 ping 成功，轨迹中 cfg 代际从 1 推进到 3/5、
   `peer_generation` 长期保持 v1，直到显式 drain 重建（第 4 节）。
4. **旧信任删除的安全判据**（两策略同一门禁）：**全部 8 个身份（含 c07/c08 类晚到/恢复节点）
   在 TTL 内都有针对当前目标的真实 v2↔v2 成功连接，且所有 v1 认证长连接已 drain 清点，
   晚到队列对账完成**，才可删除旧信任/退役旧端点。演练 A 用一次“过早收缩”的负面对照证明：
   提前删除会让恢复晚到的 c08 在**步骤 7**、c07 在**步骤 4** 重新中断，而 c01–c06 与既有旧连接仍可服务；
   演练 B 用并行 old 端点让同一类冻结节点在整个切换窗口内始终有 v1/v1 服务落点。
5. **策略取舍**：A 的 dual-trust 全局窗口让任意到达顺序都安全、回滚只需一次 trust reload，
   但需要全局信任分发与一次性旧连接 drain 协调，且窗口未覆盖的晚到节点在提前收缩时会出事；
   B 不需要全局 dual 窗口、爆炸半径按组限定、晚到节点由 old 端点兜底、回滚只需 URL 指回，
   代价是双目标/路由与逐组 drain 的编排复杂度更高。

---

## 3. 七起事故：失败步骤与当时可服务范围

### 3.1 策略 A（单目标 `:44557`）

#### `A-INC01` — c01 证书先换，服务器仍只信任 ca-old（A1 顺序窗口）

- **失败步骤：7 `server_verify_client_cert`（服务器校验客户端证书链）**
- 证据：Python `SSLError: [SSL: TLSV1_ALERT_UNKNOWN_CA] tlsv1 alert unknown ca`，`tls_alert=unknown_ca`；
  OpenSSL TLS1.2 轨迹 `error:0A000418 ... tlsv1 alert unknown ca ... SSL alert number 48`，
  `returncode=1`，且 `Verify return code: 0 (ok)`（服务器证书本身校验通过）；
  服务端事件日志对应 `handshake_failure ... verify_code=20`。
  文件：`evidence/A-INC01-server_verify_client_cert.openssl-sclient.txt`。
- **当时可服务范围（全舰队矩阵）**：**7/8 身份新握手成功** —— c02、c03、c04、c05、c06、c07、c08
  均为 `cert=old trust=old @:44557`，`server=v1/peer=v1`；**仅 c01 失败**
  （故障态 `cert=NEW trust=old`）@step7。
- 处置：A2 服务器信任扩为 dual、在线节点推送 dual 后，c01 在混合态 `srv=v1/peer=v2` 下恢复。

#### `A-INC02` — 过早删除服务器旧 CA：晚到的 c08（old 证 + dual 信任）在步骤 7 被拒（A4 负面对照）

- 背景：c01–c06 已完成 v2/v2；门禁 #1 因 c07/c08 无 v2/v2 证据裁决 `DO_NOT_REMOVE`。
  演练刻意把服务器 trust 收缩为 `server-client-new`（config_generation=4）。
- **失败步骤：7 `server_verify_client_cert`，alert 48 `unknown_ca`**。
  c08 冻结物料为 `old cert + dual trust`：客户端 trust 含 ca-new，故步骤 4 通过；
  服务器 new-only trust 不含 ca-old，拒绝其旧客户端证。
  证据：`evidence/A-INC02-server_verify_client_cert.openssl-sclient.txt`（rc=1，alert 48）。
- **当时可服务范围（同一矩阵）**：**6 个主力身份 c01–c06 全部 `srv=v2/peer=v2` 成功**；
  失败 2 个晚到节点：**c08 @step7**（本事故）与 **c07 @step4**（见 A-INC03）；
  此外 A0 建立的 c01/c03 v1 长连接因连接已建立仍在 ping 成功（见第 4 节）。
- 处置：服务器 trust 回滚 dual（gen5）后 c08 立即恢复；c07 还需补发客户端信任。

#### `A-INC03` — 完全错过轮换的 c07（old 证 + old 信任）在步骤 4 失败（A4 负面对照）

- **失败步骤：4 `client_verify_server_cert`（客户端校验服务器证书链）**
- 证据：Python `SSLCertVerificationError ... certificate verify failed: self-signed certificate in certificate chain`，
  `verify_code=19`；OpenSSL 轨迹（`evidence/A-INC03-client_verify_server_cert.openssl-sclient.txt`，rc=1）：
  `Verification error: self-signed certificate in certificate chain`、
  `verify error:num=19:self-signed certificate in certificate chain`、
  `error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed`，
  并打印链中 `depth=1 ... CN = Lab Rotation New CA (v2)`。
- **当时可服务范围**：与 A-INC02 同一矩阵 —— c01–c06 共 6 个 v2/v2 成功；
  c08 @step7、c07 @step4 失败。
- 处置：向 `state/recovery/c07-full-stale/` 同时补发 `new` 证书 + `dual` 信任后探针 v2/v2 成功
  （只回滚服务器侧信任对 c07 无效，因为它自己的 old 信任同样不认 ca-new）。

#### `A-INC04` — 收缩生效后的归档 v1 物料负向断言（A5 终态）

- 背景：门禁 #3 裁决 `REMOVE_OLD_TRUST`、旧会话 drain、客户端 trust 全部 new-only、
  服务器 reload 到 `server-new + server-client-new`（gen6）之后。
- **矩阵两行，分别落在两个步骤**：
  - `legacy-c01-oldcert-dualtrust`（旧客户端证 + dual 客户端信任）→ **step 7**，alert 48 `unknown_ca`
    （证据文件 `evidence/A-INC04-server_verify_client_cert.openssl-sclient.txt`，rc=1，alert 48）；
  - `legacy-c01-oldcert-oldtrust`（旧证 + 旧信任）→ **step 4**，verify code 19。
- **当时可服务范围**：8 个活动节点 c01–c08 已全部在 new-only 服务器上 v2/v2 成功（phase `m_a5` 矩阵）；
  本事故矩阵仅含 2 个归档负向 actor，故摘要为“新握手成功范围 0 个；失败范围 2 个”——
  这里的 0 是**该负向矩阵内**的口径，全舰队在同期 phase 矩阵中 8/8 绿。

### 3.2 策略 B（old `:44221` / new `:45235` 双目标）

#### `B-INC01` — G1 切换窗口 c02 证书先到、信任仍旧，打 new 目标在步骤 4 失败（B1）

- 构造：`fault/c02-cert-first` = c02 的 **new 证书/私钥 + old 信任**，指向 new `:45235`。
- **失败步骤：4 `client_verify_server_cert`，verify code 19**（old 客户端信任不含 ca-new）。
  证据：`evidence/B-INC01-client_verify_server_cert.openssl-sclient.txt`
  （TLS1.2 + `-verify_return_error`，`returncode=1`，解析 `client_verify_code=19`，
  `verify error:num=19:self-signed certificate in certificate chain`）。
- **当时可服务范围（`m_b1` 矩阵）**：8 个基线节点目录（c01–c08，仍 old/old）在 **old `:44221`**
  全部 `v1/v1` 成功；故障 actor c02 单独在 new @step4 失败。随后 G1（c01、c02）组内原子
  推送 new+new 并改指 new，两行断言 `v2/v2`；phase 矩阵确认 c03–c08 仍在 old 正常。

#### `B-INC02` — G2 切换窗口 c05 信任先到、证书仍旧，打 new 目标在步骤 7 失败（B2）

- 构造：`fault/c05-trust-first` = c05 的 **old 证书/私钥 + new 信任**，指向 new `:45235`。
- **失败步骤：7 `server_verify_client_cert`，alert 48 `unknown_ca`**
  （new 目标的 server-client-new 只信任 ca-new；c05 旧证由 ca-old 签发）。
  证据：`evidence/B-INC02-server_verify_client_cert.openssl-sclient.txt`
  （rc=1，`SSL alert number 48`，`Verify return code: 0 (ok)`）。
- **当时可服务范围（`m_b2` 矩阵，分组口径）**：
  - **G1（c01、c02）已在 new `:45235` 服务，2/2 `v2/v2`**；
  - **G2 未切成员 c03、c04、c06 与 G3（c07、c08）在 old `:44221` 服务，5/5 `v1/v1`**
    （c05 的活动节点目录此时仍是 old/old，其基线行在 old 同样成功）；
  - 仅故障探针 c05（信任先到态）@step7 失败。
  随后 G2 整组 c03–c06 原子切换，断言 4/4 v2/v2；矩阵只剩 c07、c08 在 old 成功。

#### `B-INC03` — old 目标退役后，三类遗留物料分别在步骤 1/4/7 失败（B4）

- 前置：门禁 B3 已 `REMOVE_OLD_TRUST`，8 节点（含冻结 straggler c07 补发迁移后）在 new 全 v2/v2；
  `old_target.stop()` 关闭 `:44221` 监听。
- 矩阵三行（`report.json` 含完整 ProbeResult）：

  | 遗留 actor / 物料 | 目标 | 失败步骤 | 证据 |
  |---|---|---|---|
  | `legacy-c08-against-retired-old`：c08 old 证 + old 信任 | old `:44221`（已关闭） | **1 `tcp_connect`** | `ConnectionRefusedError [Errno 111]`；`evidence/B-INC03-tcp_connect.openssl-sclient.txt` rc=1：`error:8000006F ... BIO_connect:Connection refused`、`connect:errno=111` |
  | `legacy-c08-oldtrust-vs-new`：c08 old 证 + old 信任 | new `:45235` | **4 `client_verify_server_cert`** code 19 | 同形态 TLS1.2 OpenSSL 证据见 `B-INC01`/`A-INC03`（num=19） |
  | `legacy-c08-oldcert-dualtrust-vs-new`：c08 old 证 + dual 信任 | new `:45235` | **7 `server_verify_client_cert`** alert 48 | 同形态证据见 `B-INC02`/`A-INC02`（alert 48） |

- **当时可服务范围**：new 目标上 8 个活动节点 c01–c08 全部 v2/v2（退役后最终矩阵 8/8 绿）；
  本事故矩阵的 3 个归档负向 actor 全部按预期失败。步骤 1 与步骤 4/7 的组合说明：
  退役旧端点与删除旧信任是两道独立闸门——端点没了先在 TCP 步失败；端点即使还在，
  信任收缩后陈旧物料也会在握手第 4 或第 7 步被拒。

---

## 4. 重载失败与“旧连接仍可用”的实测轨迹

### 4.1 两次 validate-first 重载故障（A 演练 A3）

| 注入 | 请求结果 | 拒绝阶段 | 关键错误 | live generation | 失败后跟进探针 |
|---|---|---|---|---|---|
| 损坏的应用配置 `app-bad.json` | HTTP 400 | `app_config_parse` | `app config is not valid JSON: Expecting property name enclosed in double quotes: line 1 column 58 (char 57)` | 保持 **2** | 真实探针 `ok=true` step0，conn `target-A-0030-04b1f0b6`，`server_config_generation=2` |
| server-new 证书 + `server-badkey.key.pem` | HTTP 400 | `tls_load_cert_chain` | `[X509: KEY_VALUES_MISMATCH] key values mismatch (_ssl.c:3898)` | 保持 **2** | 真实探针 `ok=true` step0，conn `target-A-0031-7c301019`，cfg=2 |

两次失败之间/之后，A-0 起建的长连接 worker 全部 ping 成功。随后正确重载
`server-new + server-client-dual + app-v2.json` 返回 200、generation=3。

### 4.2 长连接 conn_id / 代际轨迹（`sessions/*.jsonl`，canonical run）

每个 worker 启动时**一次性**加载 `cert.pem/key.pem/trust.pem` 构建 `SSLContext` 并复用单条
keep-alive 连接；之后磁盘物料被覆盖不影响该连接。下表“代际轨迹”为每个 ping 的
`(server_config_generation, server_presented_generation, peer_generation)`：

| 会话 | 节点/物料起点 | ping  ok/fail | 唯一 conn_id | 代际轨迹（按 seq） |
|---|---|---|---|---|
| `A-sess-c07-late` | c07 old/old，A1 节点离线时停 | 3/0 | `target-A-0011-7ab4eeed` | `#1–3 (1,v1,v1)` |
| `A-sess-c01-certfirst` | c01 old/old 启动；A1 其目录被推 new 证（worker 已加载旧证） | 9/0 | `target-A-0009-2a0b0cc6` | `#1–7 (1,v1,v1)` → `#8–9 (3,v2,**v1**)` |
| `A-sess-c03-trustfirst` | c03 old/old 启动；A2 其目录被推 dual 信任、A3 被推 new 证 | 8/0 | `target-A-0010-998f0b39` | `#1–5 (1,v1,v1)` → `#6–7 (3,v2,**v1**)` → `#8 (**5**,v2,**v1**)` |
| `A-sess-c01-newv2` | A5 drain 后用新物料重建 | 5/0 | `target-A-0062-f0666405` | `#1–5 (5,v2,v2)` |
| `A-sess-c03-newv2` | 同上 | 4/0 | `target-A-0063-63406838` | `#1–3 (5,v2,v2)` → `#4 (**6**,v2,v2)`（挺过最终 new-only 收缩） |
| `B-sess-G1-c01` | c01 old/old @old 目标，B1 drain | 6/0 | `target-B-old-0009-2873f94a` | 全程 `(1,v1,v1)` |
| `B-sess-G2-c04` | c04 old/old @old，B2 drain | 5/0 | `target-B-old-0010-cfad692a` | 全程 `(1,v1,v1)` |
| `B-sess-G3-c07` | c07 old/old @old，B3 drain | 4/0 | `target-B-old-0011-331f9ef4` | 全程 `(1,v1,v1)` |

读出的三个事实：

1. **重载失败零影响**：c01/c03 旧会话跨越两次 400 故障与成功重载，conn_id 不变、无失败 ping；
   配置代际从 1 跳到 3（gen2 的 dual-only 窗口没有恰好落 ping，但两次失败时 generation 确认为 2）。
2. **服务器换代会改变新报告的 `server_generation`，但旧连接的 `peer_generation` 锁定为 v1**：
   c01 会话在 gen3 后收到 `srv=v2`（holder 当前配置）而 `peer=v1`（本连接握手时实测的客户端证），
   同一条 `conn_id` 证明这是同一连接 —— 即“旧连接仍可用，但身份代际不会随磁盘推送改变”，
   必须 drain 重建才能让长连接以 v2 身份出现（`A-sess-c01-newv2` 换了新 conn_id 且 `peer=v2`）。
3. **信任收缩不杀已建立连接**：`A-sess-c03-trustfirst` 的最后一个 ping 落在 gen5
   （gen4 过早 new-only 收缩 → gen5 回滚 dual 之后），同一 conn 全程存活；
   `A-sess-c03-newv2` 则在 gen6 最终 new-only 后仍以 v2/v2 同 conn 成功。
   这正是门禁 G2（v1 长连接清点/drain）存在的原因：删旧信任只阻断新握手。

---

## 5. 门禁裁决记录（证据驱动）

门禁输入为演练全程真实探针累积的 `GateObservation`（带时间戳、双代际、URL、失败阶段），
身份注册表为 manifest 的 8 个 client 条目，TTL 300 s。

### 策略 A

| 门禁点 | 裁决 | covered（v2/v2 近期） | missing / wrong_generation | blockers |
|---|---|---|---|---|
| `A3-cert-rollout`（c02–c06 换证后） | `DO_NOT_REMOVE` | c01–c06（6） | wrong：`c07,c08`（仅有 A0 的 v1/v1 成功观测，不计 v2 覆盖） | `c07/c08: no verified v2/v2 connection`；`undrained v1-authenticated sessions: c01,c03` |
| `A4-catchup`（晚到节点补发后） | `HOLD_UNTIL_NODES_CATCH_UP` | c01–c08（8） | 无 | `undrained v1-authenticated sessions: c01,c03` |
| `A5-final`（drain 旧会话、新 v2 会话建立、客户端 trust 收缩后） | `REMOVE_OLD_TRUST` | c01–c08（8） | 无 | 无 |

注意第一门禁中 c07/c08 并非“无观测”，而是**只有 v1/v1 基线成功**，门禁将其判为
`wrong_generation` 而非覆盖 —— 防止把“旧链路还通”误当成“已完成 v2 迁移”。

### 策略 B

| 门禁点 | 裁决 | covered | blockers |
|---|---|---|---|
| `B3-cutover-complete`（G1/G2/G3 全部切完、冻结 straggler c07 已在 old 验证 v1/v1 后补发迁移至 new） | `REMOVE_OLD_TRUST` | c01–c08（8） | 无（三组旧会话已逐组 SIGTERM drain，无遗留 v1 长连接） |

`labctl gate` 命令行对同一判据的独立自检（canonical 运行之后，另起 `serve --profile new --port 19501`，
使用最终交付源码）：8 个节点目录（B 演练结束态 new/new）逐一真实探针，全部 `v2/v2`，
裁决 `REMOVE_OLD_TRUST`、退出码 0；加 `--legacy-open c01` 后裁决变为
`HOLD_UNTIL_NODES_CATCH_UP`、退出码 3，blocker 为 `undrained v1-authenticated sessions: c01`。

---

## 6. 两种策略对比

| 维度 | A：先扩大信任集合 | B：分组退流切换 |
|---|---|---|
| 核心顺序 | 服务器与在线客户端先全部进入 dual(old+new) 信任窗口 → 任意顺序换证书 → 全量验证 → drain → 收缩 new-only | old/new 双目标并行；按 canary→core→late 分组，每组 drain 旧会话 → 组内原子换 new 证+new 信任并改指 new → 组矩阵验证 |
| 全局 dual 窗口 | **需要**（服务器一次 reload dual；所有在线节点推 dual） | **不需要**（每个组直接落在 new/new 域；old 域保持 old-only 服务未切组） |
| 顺序错乱的表现 | dual 窗口内任意组合成功（实测 c01 先证后在扩信任后恢复、c03 先信任全程 OK）；窗口前/收缩后错乱才失败（A-INC01/02/03） | 错乱被限定为组内“顺序探针”单个 actor（B-INC01 c02 步4、B-INC02 c05 步7），不影响同组/他组正常流量 |
| 事故爆炸半径（实测） | A1：仅 c01（7/8 仍 OK）；A4 过早收缩：c07+c08 两个晚到节点失败，c01–c06 六个主力与旧长连接不受影响 | B1 窗口：8 基线在 old 全 OK + 1 故障 actor；B2 窗口：G1 2 个在 new、old 上 5 个基线 OK + 1 故障 actor；按组半径 ≤ 组大小 |
| 长连接/drain 成本 | 需要对全局旧长连接协调一次 drain（演练中 c01/c03 两个代表会话，A5 停止并以新物料重建） | drain 与分组绑定，每组停代表/组内会话（3 个 worker 分别在 B1/B2/B3 停止），节奏更细、串行步骤更多 |
| 晚到/冻结节点保护 | 依赖 dual 信任窗口与门禁；**若门禁未过就收缩会精确复现 c07 步4 / c08 步7 中断**（已作为负面对照演示并回滚） | old 目标在门禁前始终并行运行，冻结 c07（old/old）恢复后直接在 old 完成 v1/v1（canonical conn `target-B-old-0036-04f72644`），补发迁移到 new（`target-B-new-0017-f46fc2e0` v2/v2）后才允许退役 |
| 回滚 | 服务器 trust reload 回 dual 即救回“信任已扩/证书旧”节点（c08）；“全旧态”节点（c07）还需补发客户端 trust；单目标回滚点集中 | 节点把 URL/路由指回 old 目标即回滚，old 端点存活期间任意旧态节点都有落点；回滚粒度可到组 |
| 拓扑/编排复杂度 | 低：单目标、一套 `/admin/reload`、线性阶段 | 中高：双目标/双端口、路由或服务发现重指、分组编排与连接 inventory |
| 共同的终态判据 | 相同门禁 G1（8 身份 TTL 内真实 v2/v2）+ G2（v1 长连接 drain 清点）+ G3（晚到队列对账）+ 推荐 G4（收缩后负向验证） | 同左 |
| 本次脚本结果 | 77 探针 / 9 故障态 / 4 事故；门禁三态完整演进；退出 0 | 59 探针 / 7 故障态 / 3 事故；门禁一次通过；退出 0 |

**选型建议**：

- 若目标端点可热重载、能分发全局 dual 信任、且能安排一次全量连接 drain —— 选 **A**：步骤少、回滚快、
  dual 窗口内对客户端上线顺序完全免疫；但必须用门禁拦住“晚到节点未追上就删旧信任”的操作。
- 若舰队规模大、分组明确、要求小爆炸半径与组级回滚、或存在长时间离线的边缘节点 —— 选 **B**：
  并行旧端点是晚到节点的安全网，分组 drain 把连接代际收敛与切换绑定；成本是双拓扑与编排。
- 两者的**删除旧信任时刻是同一个证据门禁**，与策略无关。

---

## 7. 何时可以去掉旧信任（最终判据）

可以删除服务器侧旧客户端 CA（A 的 `server-client-old` / dual 中的 ca-old）并退役 old 端点（B），
当且仅当以下条件**同时**成立：

1. **全身份 v2/v2 真实连接覆盖**：身份注册表中每个节点（含 `g-late` 的 c07/c08、
   `state/recovery/` 冻结快照代表的离线恢复节点、任何 CMDB 在册但近期无心跳的节点）
   在 TTL（实验 300 s，生产建议覆盖最大探针周期 + 最晚心跳间隔）内，都有至少一条
   针对**当前目标**的成功真实连接，且响应报告 `server_presented.generation=v2` 与
   `peer.generation=v2`。推送记录、v1/v1 旧链路成功均不计入。
2. **v1 长连接已退流清点**：没有仍打开的、以 v1 客户端证书认证的长连接；
   旧连接不会因信任删除而中断，但会一直以旧身份存在，必须通过优雅 drain（SIGTERM/摘流量/
   滚动重启）关闭或显式登记接受。实验中 c03 会话跨 gen4/gen5 同一 conn 存活即证明此条不能省略。
3. **晚到队列对账完成**：所有“先收信任/先换证书/完全冻结”的异构节点都已被发现、补发（注意
   c07 类全旧态需要**客户端信任与证书两侧**都更新）并复验；恢复节点在旧端点上的兜底连接
   （策略 B）已迁移到新域。
4. **收缩后负向验证（推荐）**：用归档 v1 物料抽样打新配置，确认旧证+dual 信任落在 step 7
   alert 48、旧证+old 信任落在 step 4 code 19、指向已退役端点落在 step 1 拒绝 ——
   证明旧信任确实移除、失败步骤符合预期。

不满足时的裁决：有身份无 v2/v2 证据 → `DO_NOT_REMOVE`（继续追赶，按第 3 节步骤表定位）；
证据齐全但有 v1 长连接 → `HOLD_UNTIL_NODES_CATCH_UP`（先 drain）。
本次演练的反例量化了违反判据 1 的代价：A4 在 c07/c08 未覆盖时提前收缩，
立即造成 2 个晚到节点分别在 step 4/step 7 中断（A-INC02/03），而 6 个已切换主力与在服旧连接
不受影响 —— 这正是“避免恢复晚到的节点重新中断”的操作边界：**旧信任/旧端点的保留时长
由最慢的已登记身份与最长的未 drain 连接决定，而不是由主力切换进度决定。**

---

## 8. 产物索引

```
state/runs/drill-a-20261208-044117/
├── report.md / report.json          # 策略 A 完整报告（时间线 22 个动作、4 事故、4 阶段矩阵、5 会话、3 门禁）
├── evidence/
│   ├── A-INC01-server_verify_client_cert.openssl-sclient.txt   # step7 alert48（c01 证书先到）
│   ├── A-INC02-server_verify_client_cert.openssl-sclient.txt   # step7 alert48（c08 晚到/过早收缩）
│   ├── A-INC03-client_verify_server_cert.openssl-sclient.txt   # step4 code19（c07 全旧态）
│   ├── A-INC04-server_verify_client_cert.openssl-sclient.txt   # 收缩后 step7 负向（矩阵另含 step4 行）
│   └── server-A-events.json
└── sessions/A-sess-*.jsonl

state/runs/drill-b-20261208-044134/
├── report.md / report.json          # 策略 B 完整报告（4 阶段矩阵、3 事故、1 门禁、3 会话）
├── evidence/
│   ├── B-INC01-client_verify_server_cert.openssl-sclient.txt   # step4 code19（c02 证书先到）
│   ├── B-INC02-server_verify_client_cert.openssl-sclient.txt  # step7 alert48（c05 信任先到）
│   ├── B-INC03-tcp_connect.openssl-sclient.txt                 # step1 errno111（old 退役）
│   ├── target-B-old-events.json / target-B-new-events.json
└── sessions/B-sess-G1-c01.jsonl / B-sess-G2-c04.jsonl / B-sess-G3-c07.jsonl
```

操作手册（命令级 SOP、握手步骤决策表、回滚、生产映射）：[`../docs/RUNBOOK.md`](RUNBOOK.md)。

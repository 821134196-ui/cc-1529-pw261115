# mTLS 证书轮换运维手册（RUNBOOK）

本手册描述如何使用 `labctl` 在本机实验环境中执行两代 mTLS 证书/信任轮换，
并给出可直接搬到生产的操作程序、故障定位表、旧信任删除门禁与回滚流程。
所有命令均在 `/workspace/mtls-rotation-lab` 下执行；`./bin/labctl` 只依赖 Python 标准库与 `openssl`。

配套实测结果见 [`DRILL-REPORT.md`](DRILL-REPORT.md)，项目概览见 [`../README.md`](../README.md)。

---

## 1. 轮换模型与核心原则

### 1.1 两代 PKI

| 代际 | 根 CA | 服务器证书 | 客户端证书 | 信任束 |
|---|---|---|---|---|
| v1（old） | `Lab Rotation Old CA (v1)`，serial `110001/01ADB1` | `server-old` serial `110101/01AE15` | c01–c08：`110201..110208` | `*-old.pem`（仅 ca-old） |
| 过渡 | — | — | 同一身份同时持有两代证书 | `*-dual.pem`（ca-old + ca-new 拼接） |
| v2（new） | `Lab Rotation New CA (v2)`，serial `220001/035B61` | `server-new` serial `220101/035BC5` | c01–c08：`220201..220208` | `*-new.pem`（仅 ca-new） |

服务器证书两代使用**同一 CN/SAN**（`mtls-lab-target.local` + `127.0.0.1`），
因此客户端 hostname 校验在轮换前后都成立，失败只可能来自链信任（步骤 4/7）。

### 1.2 三个不可违背的原则

1. **验证通过才切换（validate-before-swap）**：新证书/私钥/信任/应用配置先在独立对象上全部加载、解析成功，
   再原子替换 live 配置。任何一步失败，服务继续用旧上下文，已建立的 TLS 连接不受影响。
2. **轮换推进只认真实连接证据**：配置推送成功 ≠ 节点已切。必须由目标实际握手返回的
   `server_presented.generation`（服务器当前出示的证书代际）与 `peer.generation`
   （服务器从 `getpeercert()` 读到的客户端证书代际）双 v2 确认。
3. **旧信任最后删除，且先清点连接与晚到节点**：删除旧 CA 只影响**新握手**；
   已建立的 v1 长连接会继续存活直到关闭。晚到/恢复节点可能正停留在任意旧态，
   必须全部对账并验证后才能收缩。

### 1.3 握手步骤编号（全局统一口径）

`rotlab/probe.py` 使用稳定步骤号，报告、事故、本手册共用：

| step | 稳定 stage ID | 握手位置 | 失败时的典型证据 | 含义 |
|---|---|---|---|---|
| 1 | `tcp_connect` | TCP `connect()` 到目标:端口 | `ConnectionRefusedError [Errno 111]`；s_client `error:8000006F ... BIO_connect:Connection refused` / `connect:errno=111` | 进程未监听、端口/路由错、目标已退役 |
| 2–3 | （TLS 协商 / Server Certificate） | ClientHello、ServerHello、服务器发 Certificate | `tls_handshake_other`(8) 兜底 | 版本/密码套件/协议层问题 |
| **4** | **`client_verify_server_cert`** | **客户端校验服务器证书链（对照本地 client-server trust）** | Python `SSLCertVerificationError` verify_code `18/19/20/21/26`；s_client `verify error:num=19:self-signed certificate in certificate chain` 或 `num=20:unable to get local issuer certificate`；TLS1.2 下 rc=1 | 客户端信任束不含服务器当前 CA（信任未先扩大 / 客户端 trust 过旧 / 过早收缩） |
| 5–6 | （CertificateRequest / 客户端发 Certificate） | 服务器请求客户端证书、客户端出示 | — | mTLS 双向认证段 |
| **7** | **`server_verify_client_cert`** | **服务器校验客户端证书链（对照 server-client trust）** | 客户端收到 TLS alert `unknown_ca`（**alert number 48**）/`certificate_unknown`(46)；Python `[SSL: TLSV1_ALERT_UNKNOWN_CA] tlsv1 alert unknown ca`；服务端事件 `handshake_failure` 且 `direction=server-local`、verify_code 20/19 | 服务器信任束不含客户端证书的 CA（客户端已换新证但服务器仍 old-only，或旧 CA 被过早删除） |
| 8 | `tls_handshake_other` | 密钥交换/Finished/重协商等 | 原始 `SSLError` | 协议层其他错误 |
| 9 | `http_exchange` | TLS 已建立后的 HTTP 请求/响应 | `http.client.HTTPException`、超时、非 200 | 应用层问题（此时 mTLS 已成功） |
| 0 | `ok` | 全流程成功 | `http_status=200`，报告含双代际 | 连接与证书版本均符合预期 |

> **TLS 1.3 取证注意**：TLS 1.3 中服务器在收到客户端 Certificate 之前就已发出 Finished，
> 服务器拒绝客户端证书的 alert 可能在客户端**第一次读响应**时才到达，Python 探针会依据
> alert 文本仍归类到 step 7。独立 OpenSSL 取证统一加 `-tls1_2`，使步骤 7 失败严格落在握手内
> （`SSL alert number 48`，s_client rc=1，而服务器证书校验 `Verify return code: 0 (ok)`，
> 正好把“服务器证书没问题、是客户端证书被拒”区分开）。

---

## 2. 环境初始化与自检

```bash
cd /workspace/mtls-rotation-lab

# 生成 state/pki（两代 CA、服务器/客户端证书、6 个信任束、坏私钥、manifest）
./bin/labctl init

# 自检 1：清单里应有 20 张证书 + 8 个分组
python3 -I -c "import json;m=json.load(open('state/pki/manifest.json'));print(len(m['entries']),m['groups'])"

# 自检 2：起一个新代际目标，用 c01 的 v2/new+new 物料打一次真实探针
./bin/labctl serve --profile new --port 19444 &   # 后台或另开终端；记录其 PID
./bin/labctl probe --url https://127.0.0.1:19444 --material-dir state/nodes/c01 --node c01
# 期望：ok=true, stage_step=0, server_report.server_presented.generation=v2, peer.generation=v2
kill %1                                            # 用完停止（或用记录的 PID）
```

`labctl` 全局 `--state DIR` 可把整套状态放到别处（默认 `./state`）。
探针 JSON 退出码：`0` 成功；`3` 完成了连接但握手/请求失败（报告里有分类）；`2` 参数错误。

### 2.1 三个常用取证手段（每次事故至少留两个）

1. **客户端分类探针**：`./bin/labctl probe ...` 的 JSON（`stage/stage_step/tls_alert/verify_code/error`）。
2. **服务端事件日志**：目标进程的 `/admin/events`（或演练落盘的 `evidence/server-*-events.json`），
   其中 `handshake_failure` 带 `direction=server-local` 与服务端 verify code。
3. **独立 OpenSSL 轨迹**：

```bash
openssl s_client -connect 127.0.0.1:<port> -servername mtls-lab-target.local \
  -tls1_2 -verify_return_error -showcerts \
  -cert <cert.pem> -key <key.pem> -CAfile <trust.pem> \
  <<< $'GET /v1/whoami HTTP/1.1\r\nHost: mtls-lab-target.local\r\nConnection: close\r\n\r\n'
```

判读：step 4 失败看 `verify error:num=19/20` 与 `error:0A000086 ... certificate verify failed`；
step 7 失败看 `tlsv1 alert unknown ca ... SSL alert number 48`（此时 `Verify return code: 0 (ok)`）；
step 1 看 `BIO_connect:Connection refused` / `errno=111`。

---

## 3. 策略 A：先扩大信任集合（单目标热重载）

适用：只有一个（或一组共享配置的）目标端点，可以接受一次全局 trust 扩展与一次热重载；
希望客户端证书与信任的到达顺序**任意**都不出错，且回滚最快。演练实现：`run_drill_a`
（报告 `drill-a-*`），拓扑为单个可 reload 目标 `target-A`，初始 `server-old` + `server-client-old`。

### A-0 基线与长连接布点

```bash
./bin/labctl drill-a          # 一键完整演练（含以下全部阶段与断言）
# 手动等价流程：
./bin/labctl serve --profile a --port 19443
# 全量基线：8 个节点 state/nodes/c01..c08 均为 old 证书 + old 信任
for n in c01 c02 c03 c04 c05 c06 c07 c08; do
  ./bin/labctl probe --url https://127.0.0.1:19443 --material-dir state/nodes/$n --node $n \
    | python3 -c "import json,sys;r=json.load(sys.stdin);print('$n',r['ok'],r.get('cert_generation'))"
done
# 为关键节点起持久 keep-alive 会话（模拟业务长连接；worker 启动时一次性加载物料）
mkdir -p /tmp/sess
./bin/labctl session --node c01 --material-dir state/nodes/c01 --url https://127.0.0.1:19443 \
  --out /tmp/sess/c01.jsonl --duration 600 --interval 1 &
```

验收：8/8 成功且 `srv=v1/peer=v1`；会话 JSONL 出现持续 `ping ok=true` 且 `conn_id` 固定。

### A-1 制造并观测异构上线顺序

- **证书先到**：把 c01 的新证书/私钥推到其活动目录（信任仍 old）：

  ```bash
  ./bin/labctl push --node c01 --cert-gen new
  ./bin/labctl probe --url https://127.0.0.1:19443 --material-dir state/nodes/c01 --node c01
  # 预期：ok=false step=7 server_verify_client_cert alert=unknown_ca
  # （服务器 trust 仍 only ca-old，不认 ca-new 签的 c01 新证）
  ```

  此时其余 7 个节点（c02–c08）的基线探针必须仍全部成功 —— 爆炸半径 = 仅 c01。
  这就是 `A-INC01`。

- **信任先到**：给 c03 只推 dual 信任（证书仍旧）：

  ```bash
  ./bin/labctl push --node c03 --trust-set dual
  ./bin/labctl probe --url https://127.0.0.1:19443 --material-dir state/nodes/c03 --node c03
  # 预期：成功 srv=v1 peer=v1（dual 信任同时认 old 服务器链）
  ```

- **节点离线**：停止 c07 的会话进程（`kill -TERM <session pid>`，worker 优雅退出并关闭 TLS），
  物料冻结在 `old cert + old trust`；c08 在收到 dual 信任后、换证书前再次离线，
  冻结态 = `old cert + dual trust`（对应 `state/recovery/c08-trust-expanded/` 与
  `c07-full-stale/` 两类快照）。

### A-2 核心动作：服务器先扩大信任（证书暂不换）

通过管理接口把服务器的**客户端信任**换成 dual，服务器证书仍用 old：

```bash
curl -sk -X POST https://127.0.0.1:19443/admin/reload -H 'Content-Type: application/json' -d '{
  "cert":"state/pki/server/old/server.crt.pem",
  "key" :"state/pki/server/old/server.key.pem",
  "trust":"state/pki/trust/server-client-dual.pem",
  "app_config":{"service":"mtls-lab-target","config_generation":2}}'
# 预期 HTTP 200，config_generation=2
```

随后向所有在线节点推送 dual 客户端信任（离线节点入队，稍后对账）：

```bash
for n in c01 c02 c03 c04 c05 c06 c08; do ./bin/labctl push --node $n --trust-set dual; done
```

验收矩阵：7 个在线身份全部握手成功；其中 c01 为 `server v1 / peer v2`（证书已换、信任已扩的安全混合态），
c03 为 `server v1 / peer v1`。**dual 窗口内证书与信任的到达顺序任意组合都能完成握手。**

### A-3 重载故障注入与“旧连接仍可用”验证

在切换服务器证书前，先验证重载的安全闸门（演练 `A3-reload`，两条故障都必须被拒）：

```bash
# 故障 1：应用配置不是合法 JSON
echo '{ "config_generation": 3, "bad": }' > /tmp/app-bad.json
curl -sk -o /tmp/r1.json -w '%{http_code}\n' -X POST https://127.0.0.1:19443/admin/reload \
  -H 'Content-Type: application/json' \
  -d "{\"cert\":\"state/pki/server/new/server.crt.pem\",
       \"key\":\"state/pki/server/new/server.key.pem\",
       \"trust\":\"state/pki/trust/server-client-dual.pem\",
       \"app_config_path\":\"/tmp/app-bad.json\"}"
cat /tmp/r1.json   # 400 {"ok":false,"stage":"app_config_parse",...,"current_generation":2}

# 故障 2：新服务器证书配上不匹配的私钥
curl -sk -X POST https://127.0.0.1:19443/admin/reload -H 'Content-Type: application/json' -d '{
  "cert":"state/pki/server/new/server.crt.pem",
  "key" :"state/pki/server/new/server-badkey.key.pem",
  "trust":"state/pki/trust/server-client-dual.pem"}'
# 400 {"stage":"tls_load_cert_chain","error":"...KEY_VALUES_MISMATCH...","current_generation":2}
```

**关键验证**：两次失败后，A-0 建立的 c01/c03 长连接在 `/tmp/sess/c01.jsonl`、`c03.jsonl` 中
继续有 `ping ok=true`，且 `conn_id` 与故障前完全相同（同一 TCP/TLS 连接）；
此时新发起的探针也仍报告 `server_config_generation=2`。失败重载没有替换 live 上下文。

然后执行**正确**重载（服务器切到 v2 证书，信任保持 dual，应用配置更新）：

```bash
echo '{"service":"mtls-lab-target","config_generation":3,"build":"26.11.1529-new"}' > /tmp/app-v2.json
curl -sk -X POST https://127.0.0.1:19443/admin/reload -H 'Content-Type: application/json' -d '{
  "cert":"state/pki/server/new/server.crt.pem",
  "key" :"state/pki/server/new/server.key.pem",
  "trust":"state/pki/trust/server-client-dual.pem",
  "app_config_path":"/tmp/app-v2.json"}'   # 200 config_generation=3, server_cert v2
```

重载后旧长连接 `conn_id` 不变、ping 仍成功；响应里 `server_config_generation` 已推进到 3、
服务器当前出示 v2，但该连接实测对端 `peer_generation` 仍是 **v1**（worker 启动时加载的旧客户端证书，
且 TLS 连接不可变）。这说明：**重载保护了在服连接，但 v1 身份的长连接必须靠 drain 才能完成代际收敛。**

### A-4 客户端证书分批换发 + 晚到节点对账（先不要删旧信任！）

```bash
# c02..c06 分批换发新证书（c01 已在 A-1 换好）；每批后跑 gate 式探针确认 v2/v2
for n in c02 c03 c04 c05 c06; do ./bin/labctl push --node $n --cert-gen new; done
./bin/labctl gate --url https://127.0.0.1:19443    # 此时 c07/c08 尚无 v2/v2 证据 → DO_NOT_REMOVE
```

**负面对照（演练刻意执行，用于证明门禁的必要性）**：在 c07/c08 未追上时，
把服务器信任过早收缩为 new-only（`config_generation=4`），然后用两类恢复态节点探测：

| 恢复节点冻结态 | 对 new-only 服务器的结果 | 事故 |
|---|---|---|
| c08：`old cert + dual trust`（信任曾扩大、证书没换） | step 7 `server_verify_client_cert`，alert 48 `unknown_ca`（客户端信任 dual 能认服务器 v2，故步骤 4 通过；服务器 new-only 不认 ca-old 签的旧客户端证） | `A-INC02` |
| c07：`old cert + old trust`（完全错过轮换） | step 4 `client_verify_server_cert`，verify code 19（old 信任里没有 ca-new，链中自签新 CA 不被信任） | `A-INC03` |

同一时刻 c01–c06 的 v2/v2 新连接与既有 v1 长连接**仍可服务** —— 过早删旧信任的中断范围
被严格限定在未追上的晚到节点，而不是全舰队。

**缓解与追赶**：

```bash
# 1) 服务器信任立即回滚 dual（validate-first，同一接口）
curl -sk -X POST https://127.0.0.1:19443/admin/reload -H 'Content-Type: application/json' -d '{
  "cert":"state/pki/server/new/server.crt.pem",
  "key" :"state/pki/server/new/server.key.pem",
  "trust":"state/pki/trust/server-client-dual.pem"}'   # generation=5
# 2) 晚到节点两侧物料都补发（注意 c07 连客户端信任也是旧的，必须一并更新）
./bin/labctl push --node c07 --material-dir state/recovery/c07-full-stale --cert-gen new --trust-set dual
./bin/labctl push --node c08 --material-dir state/recovery/c08-trust-expanded --cert-gen new
# 3) 重试探测：两者均恢复 v2/v2
```

回滚后 c08（dual 客户端信任）立即恢复；c07 仅回滚服务器侧不够 —— 它自己的 old 信任仍会在 step 4 失败，
必须补发客户端信任。这是“恢复晚到节点”最容易漏的一侧。

### A-5 退流、全量验证、门禁、收缩

```bash
# 1) 优雅退流 A-0 建立的 v1 长连接（SIGTERM 给 session worker 进程组；JSONL 写 stop 事件）
kill -TERM <c01_session_pid> <c03_session_pid>

# 2) 用新物料重建长连接，确认 peer_generation=v2、conn_id 与旧会话不同
./bin/labctl session --node c01 --material-dir state/nodes/c01 --url https://127.0.0.1:19443 \
  --out /tmp/sess/c01-new.jsonl --duration 600 --interval 1 &

# 3) 客户端侧先收缩：全部活动节点 trust 改 new-only
for n in c01 c02 c03 c04 c05 c06 c07 c08; do ./bin/labctl push --node $n --trust-set new; done

# 4) 门禁：8 身份近期 v2/v2 真实连接 + 无未退流 v1 会话 → REMOVE_OLD_TRUST（rc=0）
./bin/labctl gate --url https://127.0.0.1:19443

# 5) 门禁通过后，服务器信任收缩为 new-only（正式删除旧 CA）
curl -sk -X POST https://127.0.0.1:19443/admin/reload -H 'Content-Type: application/json' -d '{
  "cert":"state/pki/server/new/server.crt.pem",
  "key" :"state/pki/server/new/server.key.pem",
  "trust":"state/pki/trust/server-client-new.pem"}'   # generation=6

# 6) 收缩后负向断言：归档 v1 物料必须如预期被拒
./bin/labctl probe --url https://127.0.0.1:19443 --material-dir <legacy-c01-oldcert-dual>
#   → step 7 unknown_ca
./bin/labctl probe --url https://127.0.0.1:19443 --material-dir <legacy-c01-oldcert-oldtrust>
#   → step 4 verify_code=19
```

策略 A 完成。演练 `drill-a` 把以上全部断言、矩阵与证据自动化，产物在 `state/runs/drill-a-*/`。

---

## 4. 策略 B：双目标并行 + 分组退流切换

适用：需要更小爆炸半径、不想维护全局 dual-trust 窗口、可以同时运行 old/new 两个端点
（或蓝绿/双集群 + 路由切换），并能按组 drain 业务连接。演练实现：`run_drill_b`，
两个 `TargetServer` 同机不同端口：`target-B-old`（server-old + `server-client-old`）与
`target-B-new`（server-new + `server-client-new`），节点通过 URL 重指完成切换。

### B-0 双目标与基线

```bash
./bin/labctl serve --profile b-old --port 19443 &   # old 目标（v1/v1 域）
./bin/labctl serve --profile b-new --port 19444 &   # new 目标（v2/v2 域）
# 全部 8 节点物料保持 old/old，全部指向 old；8/8 基线成功
```

分组顺序：`g-canary={c01,c02}` → `g-core={c03..c06}` → `g-late={c07,c08}`。
每组开始前，先在 old 目标上确认组健康，并为组内代表节点起持久会话用于观察 drain。

### B-1 每组的标准切换动作（以 G1 为例）

```bash
# 1) drain：优雅停止该组在 old 上的长连接会话（SIGTERM 进程组，等待退出，必要时 SIGKILL）
kill -TERM <B-sess-G1-c01 pid>

# 2) 顺序故障探针（可选但推荐）：先让组内某节点“证书先到、信任仍旧”指向 new，
#    观测它在 step 4 失败（c02 新证 + old 信任 vs new 服务器 → verify code 19），
#    记录事故 B-INC01；此时其余 8 个基线身份在 old 上全部 OK。

# 3) 组内原子切换：该组所有节点同时推送 new 证书 + new 信任（一次 push 两个参数），
#    并把目标 URL 重指 new（生产中是路由/服务发现/配置中心切换）
./bin/labctl push --node c01 --cert-gen new --trust-set new
./bin/labctl push --node c02 --cert-gen new --trust-set new

# 4) 组内验证：逐节点真实探针必须 v2/v2（conn 落在 new 目标）
for n in c01 c02; do ./bin/labctl probe --url https://127.0.0.1:19444 --material-dir state/nodes/$n; done

# 5) 组间矩阵：未切组 c03..c08 必须仍在 old 目标 v1/v1 成功 —— 爆炸半径仅限本组窗口
for n in c03 c04 c05 c06 c07 c08; do ./bin/labctl probe --url https://127.0.0.1:19443 --material-dir state/nodes/$n; done
```

G2（c03–c06）重复时构造反向顺序故障：c05 **信任先到（new）、证书仍旧（old）** 直接打 new 目标
→ 步骤 7 `unknown_ca`（`B-INC02`）；矩阵同时显示 G1 在 new 上 v2/v2、G2 其余成员与 G3 在 old 上 v1/v1。
随后整组原子切换。G3（c07、c08）同理。

### B-2 晚到冻结节点由 old 并行端点兜底

整个切换期间 **old 目标保持运行、old 信任不收缩**。一个全程离线、物料冻结在
`c07-full-stale`（old cert + old trust）的节点恢复时：

```bash
# 它仍指向 old 目标 → 真实握手成功 v1/v1（不被轮换重新中断）
./bin/labctl probe --url https://127.0.0.1:19443 \
    --material-dir state/recovery/c07-full-stale --node c07
# ok=true srv=v1 peer=v1
# 确认后再补发迁移并改指 new
./bin/labctl push --node c07 --material-dir state/recovery/c07-full-stale \
    --cert-gen new --trust-set new
./bin/labctl probe --url https://127.0.0.1:19444 \
    --material-dir state/recovery/c07-full-stale --node c07   # v2/v2
```

这是策略 B 相对 A 的关键运维优势：**晚到节点不需要赶在信任窗口内完成迁移，
旧端点本身就是安全网**；代价是要维持双目标/双信任域直到全舰队追上。

### B-3 门禁与 old 端点退役

```bash
# 全 8 身份（含晚到节点）在 new 目标有近期 v2/v2 证据，且 old 上的组会话已逐组 drain
./bin/labctl gate --url https://127.0.0.1:19444
# → REMOVE_OLD_TRUST（演练 B 在 B3 一次通过）

# 退役 old 目标：停进程 / 摘路由 / 关闭端口（TargetServer.stop 关闭监听与在服 TLS 套接字）
# 随后三类归档物料的负向验证（B-INC03）：
./bin/labctl probe --url https://127.0.0.1:19443 --material-dir legacy/c08-oldtrust      # step1 Connection refused
./bin/labctl probe --url https://127.0.0.1:19444 --material-dir legacy/c08-oldcert-oldtrust  # step4 code19
./bin/labctl probe --url https://127.0.0.1:19444 --material-dir legacy/c08-oldcert-dualtrust # step7 unknown_ca
```

---

## 5. 旧信任删除门禁（决策规则，两种策略共用）

门禁实现在 `rotlab/labops.py::evaluate_removal_gate`，CLI 为 `./bin/labctl gate`；
演练中每次门禁的输入观测、裁决与 blockers 都写入 `report.md` 第 6 节与 `report.json`。

### 5.1 判据（全部满足才允许删除旧信任 / 退役旧端点）

- **G1 全身份近期 v2↔v2 真实连接**：身份注册表中的**每一个** node（含 canary/core/late 三组、
  含 recovery/staging 目录里的冻结节点、含离线后恢复者）在 TTL（默认 300 秒）内至少有一条
  **针对当前目标**的成功真实连接，且该连接的服务器报告同时给出
  `server_presented.generation == "v2"` 与 `peer.generation == "v2"`。
  - 只有配置推送记录、只有 v1/v1 成功（基线）、只有失败探针，都**不算覆盖**。
  - 观测必须来自实际握手（`probe_once` / session ping 的 `/v1/whoami`、`/v1/ping` 报告）。
- **G2 长连接清点完成**：不存在仍打开的、以 v1 客户端证书认证的长连接。
  信任删除不会主动断开已建立连接（TLS 上下文与套接字已绑定），所以这类连接必须通过
  优雅 drain（SIGTERM/滚动重启/连接排空）关闭，或由变更负责人显式接受并记录其收尾时间。
  CLI 用 `--legacy-open c01 c03`（空格分隔多个 node id）把未 drain 的会话报入门禁。
- **G3 晚到队列对账**：`state/recovery/`、离线节点、登记在 CMDB/身份注册表但近期无探针的节点
  必须逐个核对状态并完成迁移；门禁的身份列表来自 manifest 的全部 client 条目，
  不会因为某个节点当前不在矩阵里就省略。
- **G4 收缩后负向验证（推荐）**：删除后用归档 v1 物料抽样探测，确认旧物料按预期在
  step 7（dual 信任残留 + 旧证）或 step 4（old-only 信任）失败，证明收缩真实生效且新链路严格。

### 5.2 裁决三态

| 裁决 | 条件 | 动作 |
|---|---|---|
| `REMOVE_OLD_TRUST`（CLI rc=0） | G1 全绿 **且** 无未 drain 的 v1 长连接 | 执行服务器 trust → new-only（策略 A 热重载 gen6 / 策略 B 退役 old 端点），随后做 G4 |
| `HOLD_UNTIL_NODES_CATCH_UP`（rc=3） | G1 全绿但 G2 有遗留 v1 长连接 | 不删信任；先 drain 旧会话、用新物料重建并复验 |
| `DO_NOT_REMOVE`（rc=3） | 有身份无近期成功（missing）或只有 v1/v1/非 v2v2 成功（wrong_generation） | 继续推送/修复/等待晚到节点；按事故表定位 step 4/7 |

演练 A 的三次门禁完整演示了三态演进：
`A3-cert-rollout → DO_NOT_REMOVE`（c07/c08 仅有 v1 基线观测、c01/c03 旧会话未 drain）
→ `A4-catchup → HOLD_UNTIL_NODES_CATCH_UP`（8 身份 v2/v2 已齐，仅剩 c01/c03 v1 长连接）
→ `A5-final → REMOVE_OLD_TRUST`（drain 完成、新 v2 会话在服）。
演练 B 在 B3 一次得到 `REMOVE_OLD_TRUST`（分组 drain 天然完成 G2）。

### 5.3 为什么提前删除会重新中断晚到节点（实测反例）

- 对 **old cert + old trust** 的完全陈旧节点（c07）：服务器换成 v2 证书 + new-only 信任后，
  客户端在**步骤 4** 就因不信任 ca-new 而失败（verify code 19）——它甚至走不到出示客户端证书。
- 对 **old cert + dual trust** 的“信任先到”节点（c08）：客户端能在步骤 4 通过，
  但服务器 new-only 信任拒绝 ca-old 签发的旧客户端证，在**步骤 7** 收到 alert 48 `unknown_ca`。
- 两类节点的恢复动作不同：前者必须同时补发**客户端信任 + 新证书**；后者通常只差**新证书**。
- 此时已切换的 c01–c06 与所有已建立旧连接仍可服务，中断范围可由矩阵逐行给出。

---

## 6. 重载失败处理与回滚

### 6.1 重载阶段与错误码

`ConfigHolder.reload` 的验证顺序与 `ReloadError.stage`：

| stage | 触发 | HTTP | 现场表现 | 处置 |
|---|---|---|---|---|
| `app_config_read` | `app_config_path` 不存在/不可读 | 400 | `app config missing` | 修正发布路径/权限后重试；live 配置不变 |
| `app_config_parse` | 应用配置 JSON 非法或非对象 | 400 | `Expecting property name...`（演练故障 1） | 修复配置语法，走 CI 校验；不要带着坏配置重载 |
| `request_json` | /admin/reload 请求体本身不是 JSON | 400 | 请求解析失败 | 修正调用方 |
| `tls_load_cert_chain` | 证书/密钥缺失、不可读或不匹配 | 400 | `KEY_VALUES_MISMATCH`（演练故障 2） | 核对 cert/key 是否同一对、权限；用 `openssl x509 -noout -modulus` 与 `openssl rsa -noout -modulus` 比对 |
| `tls_load_trust` | 信任束 PEM 非法/不可读 | 400 | `load_verify_locations` 失败 | 检查 PEM 拼接顺序与文件完整性 |
| （成功） | 全部验证通过 | 200 | `config_generation` +1，原子替换上下文 | 观察 `/admin/state` 与探针代际 |

设计保证：所有校验都在**新构建的 `SSLContext` 和新解析的配置对象**上完成，
替换发生在锁内最后一步；失败时 `generation` 不增加、`self._ctx` 不变，
accept 循环为每条新连接快照 `holder.context()`，既有连接持有自己的 TLS 套接字。

### 6.2 回滚

- **配置/信任回滚**：用已知良好的物料再调一次 `/admin/reload`（例如 trust 从 new-only 回到 dual，
  或证书回到 server-old + dual）。回滚本身也走 validate-first，回滚请求失败不会让现状更糟。
- **客户端回滚**：`./bin/labctl push --node <n> --cert-gen old --trust-set dual`
  （或按节点实际所处阶段选择 old/dual/new 组合），然后立即 `probe` 验证。
- **策略 B 回滚**：把节点 URL 指回仍在运行的 old 目标即可；只要 old 目标与 old 信任未退役，
  任意旧态节点都有服务落点。这是 B 相比 A 在回滚速度上的优势。
- **连接层**：回滚后旧长连接若已因失败断开，session worker/业务客户端会在下一 tick 重连；
  worker 的重连使用启动时加载的上下文，因此**物料变更后需要重启 worker/业务进程**才能让长连接
  呈现新证书（这正是 drain + 重建的原因）。

---

## 7. 报告与日志怎么读

每次 `drill-a/drill-b` 在 `state/runs/<drill>-<YYYYMMDD-HHMMSS>/` 落盘：

- `report.md`：
  1. Conclusion（策略结论）；2. Timeline（每个动作与关键返回）；
  3. Incidents（每个事故的失败步骤、方向、alert/verify 码、原始错误、OpenSSL 决定性行、
     该时刻**全舰队矩阵**与可服务范围、修复建议）；
  4. 各阶段矩阵；5. 长连接会话表（conn_id 与 `(cfg,srv,peer)` 代际轨迹）；
  6. 门禁裁决；7. 指标 JSON。
- `report.json`：上述全部结构的机读版（含每个探针、矩阵行、门禁 criteria、证据 verdict）。
- `evidence/*.openssl-sclient.txt`：完整 s_client 命令行（含实际端口与物料路径）、returncode、完整输出；
  报告头部的 `verdict` 解析出 `client_verify_code / alert_number / alert_name / connect_refused`。
- `evidence/server-*-events.json`：目标事件流（`server_start / connection_established /
  handshake_failure / reload_ok / reload_failed / connection_closed`）。
- `sessions/*.jsonl`：worker 每行一个事件（`start/connected/ping/stop`），ping 含
  `conn_id, server_config_generation, server_generation, peer_generation, peer_node_id, tls_version`。

快速复核某次运行：

```bash
RUN=state/runs/drill-a-20261208-044117
sed -n '/## 3. Incidents/,/## 4/p' $RUN/report.md     # 事故步骤与矩阵
python3 -I -c "import json;r=json.load(open('$RUN/report.json'));print(r['metrics']);[print(g['phase'],g['decision'],g['blockers']) for g in r['gate_decisions']]"
```

---

## 8. 从实验环境映射到生产

| 本实验 | 生产对应物 |
|---|---|
| `openssl` + `pki_init.sh` 两代自签 CA | 内部 PKI / 私有 CA 层级 / Vault PKI / SPIFFE；轮换即新增一代 CA 与交叉信任 |
| `state/pki/trust/*-dual.pem` 手工拼接 | 信任分发（配置中心、节点 agent、证书注入 sidecar）；dual = 新旧 CA 同包 |
| `labctl push` 原子文件拷贝 | 配置/证书下发通道（Ansible、Salt、consul-template、cert-manager、node agent）；保持原子 rename 与 key 0600 |
| `TargetServer` 的 `/admin/reload` validate-before-swap | 业务服务的 SIGHUP/管理 API/滚动部署；要求“先校验新配置与证书链再切换”，失败保留旧进程/旧上下文 |
| `session_worker` 单连接 keep-alive | 真实业务长连接（gRPC/数据库/消息队列/HTTP keep-alive）；轮换时按组 drain（摘流量 → 等在途结束 → 关闭连接） |
| `probe_once` + `/v1/whoami` 版本报告 | 边车/诊断探针、证书版本遥测（证书 serial/指纹 + 代际标签）、服务网格 mTLS 遥测 |
| `evaluate_removal_gate` + manifest 身份表 | CMDB/节点注册表 + 近期握手遥测 + 连接 inventory；门禁接入变更系统，未满足则阻止旧 CA 下线工单 |
| 双目标并行（策略 B） | 蓝绿/双集群/新旧端点并存 + 服务发现权重切换；旧端点保留到门禁后退役 |

生产落地时建议把 TTL 设为大于一个完整探针周期并覆盖最晚一批节点的心跳间隔；
把“晚到节点”定义为超过 SLA 未上报的身份并单独建账；删除旧信任属于不可逆性较高的变更，
应先有 G4 负向验证与回滚预案（保留 dual 包与旧端点至少一个观察周期）。

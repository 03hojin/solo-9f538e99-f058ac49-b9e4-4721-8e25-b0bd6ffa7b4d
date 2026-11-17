# TCP 延迟代理（慢链路“上传结束收不到回执”复现工具，含目标侧 TLS 信任）

带网页的 TCP 延迟代理：可配置目标地址、上下行延迟与**目标侧 TLS 信任**，网页上直接
上传文件试传，实时显示每条连接的回执、TLS 状态、双向字节数与缓冲峰值。用于在本地复现
慢链路下“上传结束却收不到回执”的问题，并验证“只向身份可信的接收端发送上传”。

## 快速开始（Docker Compose）

```bash
docker compose up --build
```

启动五个服务：

| 服务 | 作用 | 端口 |
| --- | --- | --- |
| `certs-init` | 一次性生成两套测试 CA 与接收端证书（共享卷 `/certs`） | — |
| `receiver` | 明文示例接收端（保留原明文行为） | 容器内 9000 |
| `receiver-tls` | TLS 接收端，证书由 `testca` 签发 | 容器内 9443 |
| `receiver-tls-other` | TLS 接收端，证书由另一套 `otherca` 签发 | 容器内 9444 |
| `proxy` | 网页 / API + TCP 延迟代理 | 宿主 `8000`（网页）、`7000`（TCP） |

* 网页 / API：http://localhost:8000
* TCP 延迟代理监听：`localhost:7000`（可直接对接设备或客户端）
* 明文接收端：容器网络内 `receiver:9000`（先发欢迎行，读到 EOF 后回
  `RECEIPT bytes=<n> sha256=<hex>`）
* TLS 接收端：`receiver-tls:9443`（testca）、`receiver-tls-other:9444`（otherca）

### 在网页上切换信任材料试传

1. 打开网页，在“目标侧 TLS”卡片：
   * 勾选**启用 TLS**；
   * 填写**服务端名称**（SNI 与证书主机名校验名，如 `receiver-tls`，可与目标地址不同）；
   * 在“测试 CA”处点击按钮一键填充 `testca.ca.pem`（也可手工粘贴任意受信 CA PEM）。
2. 把目标地址改为 `receiver-tls:9443`，保存后在“上传试传”里选文件试传——
   证书链与名称校验通过，回执正常返回。
3. 把受信 CA 换成 `otherca.ca.pem`（或把服务端名称改成证书 SAN 之外的名字）再试——
   握手/证书链/名称校验失败，**试传显示失败、连接记录标记 error，且没有任何上传字节
   被转发，也不会降级为明文**。
4. 取消勾选“启用 TLS”保存，即恢复原明文行为。

## 目标侧 TLS 的关键语义

* **仅信任所粘贴的 CA**：代理构建的客户端 TLS 上下文只加载网页粘贴的 PEM，
  不使用系统默认 CA；`check_hostname=True`、`CERT_REQUIRED`、TLS ≥ 1.2。
* **失败即不转发、不降级**：TLS 握手、证书链、主机名任一校验失败时，连接在创建
  转发泵之前就终止，客户端上传字节不会发往目标，也不存在任何明文回退路径。
* **空回执不算成功**：试传只有在收到非空回执时才标记 `ok=true`；对端无回执断开、
  握手失败等一律报失败，并把代理侧连接错误（含校验原因）带回网页。
* **配置快照原子性**：每条连接在 accept 时快照整份配置。目标地址、TLS 开关、
  服务端名称、受信 CA 来自同一次已保存配置；证书切换与上传交错时，已接通的连接
  沿旧配置传完并取得回执，之后建立的新连接才使用新配置。
* **保存前校验、失败保留原配置**：后端在应用配置前校验 PEM 可解析为 X.509、
  启用 TLS 时名称合法且 CA 非空；校验失败返回 400，**原配置完全不变**，网页回显原配置。
* **TLS 半关闭**：TLS 不支持裸 TCP 半关闭。代理与 TLS 接收端都基于
  `ssl.SSLObject + MemoryBIO` 自行驱动 TLS（`proxy/app/tlsio.py`、
  `receiver/tlsio.py`）：上行发完发送 `close_notify` 但保持连接，下行继续读对端
  据此发出的回执，确保“上传结束→对端 EOF→回执”的顺序在 TLS 下同样成立。

## 复现“慢链路收不到回执”（明文，无需 TLS）

1. 把上行/下行延迟调大（例如各 2000 ms）；
2. 在“上传试传”里选一个文件开始试传；
3. 在“活动连接”里观察：上行缓冲被 64 KiB 上限顶住、EOF 等待队列冲刷后才
   半关闭、回执（下行尾部）在延迟后才到达——上传“结束”与回执到达之间的
   时间差即慢链路效应。

## 关键语义（实现于 `proxy/app/engine.py`）

* **延迟起算**：每个数据块的投递时刻 = 代理读到它的时刻 + 延迟；队列按
  FIFO 投递，连续数据流水通过延迟线，不按读取块数累加等待。
* **64 KiB 应用缓冲**：每方向“已读未写”字节数上限 64 KiB，满则暂停该向
  读取（反向与别的连接不受影响）。
* **半关闭**：收到单向 EOF 后，先把该向待发字节全部写出，再转发半关闭
  （明文 `write_eof`，TLS `close_notify`）；反向继续传输直到结束。
* **断连释放**：正常结束或对端 RST 都会取消泵任务、清空队列、关闭两侧
  连接，并把连接移入历史表。
* **配置快照**：每条连接在 accept 时快照配置，整条连接沿用。

## 本地开发（不用 Docker）

先生成测试证书（等价于 compose 的 `certs-init`）：

```bash
mkdir -p /tmp/tls-certs && sh certs/gen-test-certs.sh /tmp/tls-certs
```

再起接收端与代理（建议各开一个终端）：

```bash
pip install -r proxy/requirements.txt

# 明文接收端
PORT=19000 python3 receiver/server.py
# TLS 接收端（testca）
PORT=19443 TLS_CERT=/tmp/tls-certs/receiver.full.pem \
  TLS_KEY=/tmp/tls-certs/receiver.key.pem python3 receiver/server.py
# TLS 接收端（otherca，用于不信任试传）
PORT=19444 TLS_CERT=/tmp/tls-certs/other-receiver.full.pem \
  TLS_KEY=/tmp/tls-certs/other-receiver.key.pem python3 receiver/server.py

# 代理
cd proxy && TEST_CA_DIR=/tmp/tls-certs \
  LISTEN_PORT=17000 TARGET_HOST=127.0.0.1 TARGET_PORT=19000 \
  UP_DELAY_MS=300 DOWN_DELAY_MS=300 \
  uvicorn app.main:app --host 127.0.0.1 --port 18000
```

## 自测

```bash
python3 tests/selftest.py
```

前置：按上面方式起好明文接收端（19000）、两个 TLS 接收端（19443/19444）与代理
（网页 18000 / TCP 17000），证书在 `/tmp/tls-certs`（可用 `TEST_CA_DIR` 等
环境变量覆盖，见脚本头注释）。

覆盖（38 项）：

* 明文基线：回执字节数/SHA-256、延迟流水化、64 KiB 缓冲上限与峰值、
  EOF 先冲刷再半关闭、连接级配置快照、并发上传、RST 断连释放；
* TLS：保存前材料校验与原配置保留、受信 CA + 名称匹配上传成功、
  证书链不信任/主机名不符/TLS 打明文目标三类失败均零上行字节且不降级、
  切换信任材料后成功、证书切换与上传交错时的快照原子性、关闭 TLS 恢复明文、
  空回执不报成功。

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/config` | 当前配置与监听状态（含 TLS 字段） |
| POST | `/api/config` | 更新配置（仅影响新连接）；TLS 材料校验失败返回 400 且保留原配置 |
| GET | `/api/test-cas` | 列出随容器生成的测试 CA PEM，供网页一键填充 |
| GET | `/api/connections` | 活动+历史连接：TLS 状态、双向字节数、缓冲当前/峰值、回执尾部、错误 |
| POST | `/api/test-upload` | multipart 上传文件，经代理试传并返回回执（空回执/握手失败均报失败） |
| POST | `/api/history/clear` | 清空历史连接 |

## 目录结构

```
docker-compose.yml        # certs-init + 明文/TLS 接收端 + 代理 一键启动
certs/
  Dockerfile              # 仅含 openssl 的证书生成 init 镜像
  gen-test-certs.sh       # 生成 testca / otherca 两套 CA 与接收端证书
proxy/
  Dockerfile
  requirements.txt
  app/
    main.py               # FastAPI：配置/校验/统计/试传/网页
    engine.py             # 延迟代理引擎（asyncio，连接级配置快照、TLS 接入）
    tlsio.py              # SSLObject+MemoryBIO TLS 流（支持半关闭后读回执）
    static/index.html     # 网页（目标侧 TLS 配置、测试 CA 填充、试传）
receiver/
  Dockerfile
  server.py               # 示例接收端：欢迎行 + EOF 后回执；可明文可 TLS
  tlsio.py                # 与 proxy 相同的 BIO TLS 服务端原语
tests/selftest.py         # 端到端自测（明文 + TLS 共 38 项）
```

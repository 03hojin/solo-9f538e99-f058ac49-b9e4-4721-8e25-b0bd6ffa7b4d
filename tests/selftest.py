#!/usr/bin/env python3
"""端到端自测：验证延迟代理的关键语义与目标侧 TLS 信任逻辑。

前置（见 README）：
  * 示例接收端监听 127.0.0.1:19000（明文）
  * TLS 接收端 127.0.0.1:19443（由 TEST_CA 签发，默认测试 CA 目录下 testca）
  * 另一套 CA 签发的 TLS 接收端 127.0.0.1:19444（otherca，用于不信任试传）
  * 代理网页/API 在 127.0.0.1:18000，代理 TCP 监听 127.0.0.1:17000

运行：python3 tests/selftest.py
可用环境变量覆盖：
  WEB_URL / PROXY_HOST / PROXY_PORT / TARGET
  TLS_TARGET（默认 127.0.0.1:19443）/ TLS_OTHER_TARGET（默认 127.0.0.1:19444）
  TEST_CA_DIR（默认 /tmp/tls-certs；找不到测试 CA 时跳过 TLS 用例）
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import socket
import struct
import sys
import time
from pathlib import Path

import httpx

WEB = os.environ.get("WEB_URL", "http://127.0.0.1:18000")
PROXY_HOST = os.environ.get("PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.environ.get("PROXY_PORT", "17000"))
TARGET_HOST, TARGET_PORT = os.environ.get("TARGET", "127.0.0.1:19000").rsplit(":", 1)
TLS_HOST, TLS_PORT = os.environ.get("TLS_TARGET", "127.0.0.1:19443").rsplit(":", 1)
OTHER_HOST, OTHER_PORT = os.environ.get("TLS_OTHER_TARGET", "127.0.0.1:19444").rsplit(":", 1)
TEST_CA_DIR = Path(os.environ.get("TEST_CA_DIR", "/tmp/tls-certs"))

failures: list[str] = []


def check(name: str, cond: bool, detail: str = ""):
    print(f"[{'ok ' if cond else 'FAIL'}] {name}" + (f"  {detail}" if detail else ""))
    if not cond:
        failures.append(name)


async def set_cfg(client: httpx.AsyncClient, *, up: float, down: float,
                  target: str | None = None, tls_enabled: bool = False,
                  tls_server_name: str = "", tls_ca_pem: str = ""):
    host, port = (target or f"{TARGET_HOST}:{TARGET_PORT}").rsplit(":", 1)
    r = await client.post("/api/config", json={
        "listen_host": "0.0.0.0", "listen_port": PROXY_PORT,
        "target_host": host, "target_port": int(port),
        "up_delay_ms": up, "down_delay_ms": down,
        "tls_enabled": tls_enabled, "tls_server_name": tls_server_name,
        "tls_ca_pem": tls_ca_pem})
    r.raise_for_status()
    d = r.json()
    assert d["listening"], d
    return d


def read_ca(name: str) -> str:
    return (TEST_CA_DIR / name).read_text()


async def latest_history(client: httpx.AsyncClient):
    d = (await client.get("/api/connections")).json()
    return d["history"][0] if d["history"] else None


async def upload(client: httpx.AsyncClient, payload: bytes, name="blob.bin"):
    r = await client.post("/api/test-upload", files={"file": (name, payload)})
    r.raise_for_status()
    return r.json()


async def find_conn(client: httpx.AsyncClient, up_bytes: int, retries: int = 30):
    """按上行字节数精确定位一条连接（先历史后活动）。"""
    for _ in range(retries):
        d = (await client.get("/api/connections")).json()
        for c in d["history"] + d["active"]:
            if c["up"]["bytes"] == up_bytes:
                return c
        await asyncio.sleep(0.2)
    return None


async def main():
    async with httpx.AsyncClient(base_url=WEB, timeout=httpx.Timeout(300.0, connect=10.0)) as client:
        # 0. 服务起来且在监听
        d = (await client.get("/api/config")).json()
        check("web api up, proxy listening", d.get("listening") is True, str(d))

        await set_cfg(client, up=300, down=300)

        # 1. 上传 1 MiB：回执须带正确字节数与 SHA-256（隐含验证：EOF 在全部
        #    待发字节之后才转发，否则接收端统计不到完整大小）
        payload = os.urandom(1024 * 1024)
        sha = hashlib.sha256(payload).hexdigest()
        t0 = time.monotonic()
        res = await upload(client, payload)
        dt = time.monotonic() - t0
        check("upload ok", res.get("ok") is True, str(res)[:300])
        check("welcome line received", bool(res.get("welcome")), str(res.get("welcome")))
        receipt = res.get("receipt", "")
        check("receipt byte count matches", f"bytes={len(payload)}" in receipt, receipt)
        check("receipt sha256 matches", sha in receipt, receipt)
        # 流水化：1 MiB = 64 个 16KiB 块，若按块累加等待需 >= 64*0.3s ≈ 19s
        check("delay pipelined (not per-chunk)", dt < 8.0, f"{dt:.2f}s for 1 MiB @300ms")

        # 2. 统计：双向字节数、64 KiB 缓冲上限
        conn = await find_conn(client, len(payload))
        check("connection stats recorded", conn is not None)
        if conn:
            check("up bytes counted", conn["up"]["bytes"] == len(payload), str(conn["up"]))
            check("down bytes counted", conn["down"]["bytes"] > 0, str(conn["down"]))
            check("up buffer peak <= 64 KiB", conn["up"]["peak"] <= 65536, str(conn["up"]["peak"]))
            check("up buffer peak reaches 64 KiB", conn["up"]["peak"] == 65536,
                  str(conn["up"]["peak"]))
            check("receipt captured in stats", sha in conn.get("receipt", ""),
                  conn.get("receipt", "")[-80:])

        # 3. 每条连接沿用建立时的配置：连接中途改配置不影响它
        await set_cfg(client, up=1500, down=1500)
        reader, writer = await asyncio.open_connection(PROXY_HOST, PROXY_PORT)
        await asyncio.wait_for(reader.readline(), 30)  # 欢迎行
        data = b"snapshot-test-" + b"x" * 200
        writer.write(data)
        await writer.drain()
        await asyncio.sleep(0.3)  # 让数据进入延迟线
        await set_cfg(client, up=0, down=0)  # 连接中途改配置
        writer.write_eof()
        receipt_b = await asyncio.wait_for(reader.read(), 60)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        check("snapshot conn receipt ok", f"bytes={len(data)}".encode() in receipt_b,
              receipt_b.decode(errors="replace"))
        conn2 = await find_conn(client, len(data))
        check("connection kept establish-time config",
              conn2 is not None and conn2["up_delay_ms"] == 1500
              and conn2["down_delay_ms"] == 1500,
              f"up={conn2 and conn2['up_delay_ms']} down={conn2 and conn2['down_delay_ms']}")

        # 4. 并发上传互不影响
        await set_cfg(client, up=200, down=200)
        payloads = [os.urandom(256 * 1024) for _ in range(3)]
        results = await asyncio.gather(*(upload(client, p, f"c{i}.bin")
                                         for i, p in enumerate(payloads)))
        ok = all(r.get("ok") and hashlib.sha256(p).hexdigest() in r.get("receipt", "")
                 for r, p in zip(results, payloads))
        check("3 concurrent uploads, receipts correct", ok,
              str([r.get("receipt") for r in results]))

        # 5. 异常断连（RST）后释放队列与连接
        before = {c["id"] for c in (await client.get("/api/connections")).json()["history"]}

        def rst():
            s = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=5)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.sendall(b"reset-me")
            s.close()  # 发 RST（在途数据可能被丢弃，故不按字节数识别该连接）
        await asyncio.to_thread(rst)
        rst_conn = None
        for _ in range(30):
            d = (await client.get("/api/connections")).json()
            for c in d["history"]:
                if c["id"] not in before:
                    rst_conn = c
                    break
            if rst_conn is not None:
                break
            await asyncio.sleep(0.2)
        check("reset connection moved to history", rst_conn is not None)
        if rst_conn is not None:
            active_ids = {c["id"] for c in (await client.get("/api/connections")).json()["active"]}
            check("reset connection released from active set", rst_conn["id"] not in active_ids,
                  f"state={rst_conn['state']} error={rst_conn['error']}")

        # ===== 目标侧 TLS 信任链路 =====
        testca = TEST_CA_DIR / "testca.ca.pem"
        otherca = TEST_CA_DIR / "otherca.ca.pem"
        if not (testca.exists() and otherca.exists()):
            print(f"\n[skip] TLS cases: test CAs not found in {TEST_CA_DIR}")
        else:
            good_ca, bad_ca = read_ca("testca.ca.pem"), read_ca("otherca.ca.pem")
            tls_target = f"{TLS_HOST}:{TLS_PORT}"
            other_target = f"{OTHER_HOST}:{OTHER_PORT}"

            # 6. 保存前校验：坏 PEM / 缺名称 / 缺 CA 一律 400，且原配置保留
            before = (await client.get("/api/config")).json()["config"]
            bad_cases = [
                {"tls_enabled": True, "tls_server_name": "receiver-tls",
                 "tls_ca_pem": "not-a-pem"},
                {"tls_enabled": True, "tls_server_name": "",
                 "tls_ca_pem": good_ca},
                {"tls_enabled": True, "tls_server_name": "receiver-tls",
                 "tls_ca_pem": ""},
                {"tls_enabled": True, "tls_server_name": "bad name!",
                 "tls_ca_pem": good_ca},
                {"tls_enabled": False, "tls_server_name": "",
                 "tls_ca_pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"},
            ]
            rejected = True
            for i, extra in enumerate(bad_cases):
                body = {
                    "listen_host": "0.0.0.0", "listen_port": PROXY_PORT,
                    "target_host": TLS_HOST, "target_port": int(TLS_PORT),
                    "up_delay_ms": 100, "down_delay_ms": 100, **extra}
                r = await client.post("/api/config", json=body)
                if r.status_code != 400:
                    rejected = False
                    print(f"  case {i} expected 400, got {r.status_code}: {r.text[:200]}")
            check("invalid TLS material rejected (400) before saving", rejected)
            after = (await client.get("/api/config")).json()["config"]
            check("old config retained after rejected save", after == before,
                  f"before={before} after={after}")

            # 7. 受信 CA + 名称匹配：TLS 上传成功，回执正确，连接记录标记 TLS
            await set_cfg(client, up=100, down=100, target=tls_target,
                          tls_enabled=True, tls_server_name="receiver-tls",
                          tls_ca_pem=good_ca)
            payload_tls = os.urandom(300 * 1024)
            sha_tls = hashlib.sha256(payload_tls).hexdigest()
            res = await upload(client, payload_tls, "tls-good.bin")
            check("TLS upload ok with trusted CA", res.get("ok") is True, str(res)[:300])
            check("TLS receipt sha256 matches", sha_tls in res.get("receipt", ""),
                  res.get("receipt", ""))
            conn = await find_conn(client, len(payload_tls))
            check("conn recorded as TLS with server name",
                  conn is not None and conn["tls"] is True
                  and conn["tls_server_name"] == "receiver-tls",
                  str(conn and {k: conn[k] for k in ("tls", "tls_server_name", "error")}))

            # 8. 证书链不信任（粘贴 other CA 连 testca 服务端）：失败、零上行字节、
            #    不降级明文、试传不报成功、错误进入连接记录
            await set_cfg(client, up=100, down=100, target=tls_target,
                          tls_enabled=True, tls_server_name="receiver-tls",
                          tls_ca_pem=bad_ca)
            res = await upload(client, b"should-never-be-forwarded" * 64,
                               "tls-untrusted.bin")
            check("untrusted chain upload not reported ok", res.get("ok") is False,
                  str(res)[:300])
            check("no empty-receipt false success", "receipt" not in res or not res.get("ok"))
            bad_conn = await latest_history(client)
            check("untrusted chain recorded as error",
                  bad_conn is not None and bad_conn["state"] == "error"
                  and bad_conn["tls"] is True,
                  str(bad_conn and bad_conn.get("error")))
            check("zero upload bytes forwarded on TLS failure",
                  bad_conn is not None and bad_conn["up"]["bytes"] == 0,
                  str(bad_conn and bad_conn["up"]))
            check("error mentions verification failure, no plaintext fallback",
                  bad_conn is not None and (
                      "certificate verify failed" in (bad_conn.get("error") or "")
                      or "CERTIFICATE_VERIFY_FAILED" in (bad_conn.get("error") or "")),
                  str(bad_conn and bad_conn.get("error")))

            # 9. 主机名校验失败（名称不在 SAN）：同样零字节、失败、不降级
            await set_cfg(client, up=100, down=100, target=tls_target,
                          tls_enabled=True, tls_server_name="wrong-name.example",
                          tls_ca_pem=good_ca)
            res = await upload(client, b"name-mismatch-payload" * 64,
                               "tls-badname.bin")
            check("hostname mismatch upload not reported ok",
                  res.get("ok") is False, str(res)[:300])
            name_conn = await latest_history(client)
            check("hostname mismatch recorded, zero bytes, no fallback",
                  name_conn is not None and name_conn["state"] == "error"
                  and name_conn["up"]["bytes"] == 0
                  and "Hostname mismatch" in (name_conn.get("error") or ""),
                  str(name_conn and name_conn.get("error")))

            # 10. 目标实际是明文服务却启用 TLS：握手失败，不降级明文
            await set_cfg(client, up=100, down=100,
                          target=f"{TARGET_HOST}:{TARGET_PORT}",
                          tls_enabled=True, tls_server_name="receiver-tls",
                          tls_ca_pem=good_ca)
            res = await upload(client, b"plain-target-no-fallback" * 64,
                               "tls-vs-plain.bin")
            check("TLS-to-plaintext target fails (no downgrade)",
                  res.get("ok") is False, str(res)[:300])
            plain_conn = await latest_history(client)
            check("TLS-to-plaintext recorded error with zero upload bytes",
                  plain_conn is not None and plain_conn["state"] == "error"
                  and plain_conn["up"]["bytes"] == 0,
                  str(plain_conn and plain_conn.get("error")))

            # 11. 切换另一套信任材料：信任 otherca 后连 otherca 服务端成功；
            #     同一份保存配置里目标/TLS 开关/名称/CA 一致生效
            await set_cfg(client, up=100, down=100, target=other_target,
                          tls_enabled=True, tls_server_name="receiver-tls",
                          tls_ca_pem=bad_ca)
            payload_other = os.urandom(128 * 1024)
            res = await upload(client, payload_other, "tls-other.bin")
            check("upload succeeds after switching trust material",
                  res.get("ok") is True
                  and hashlib.sha256(payload_other).hexdigest()
                      in res.get("receipt", ""), str(res)[:300])

            # 12. 证书切换与上传交错：已接通连接沿旧配置传完并取到回执，
            #     新连接使用新保存配置（快照原子性）
            await set_cfg(client, up=800, down=800, target=tls_target,
                          tls_enabled=True, tls_server_name="receiver-tls",
                          tls_ca_pem=good_ca)
            reader, writer = await asyncio.open_connection(PROXY_HOST, PROXY_PORT)
            await asyncio.wait_for(reader.readline(), 30)  # 欢迎行经 TLS 链路返回
            part1 = b"interleave-old-cfg-" + os.urandom(64 * 1024)
            writer.write(part1)
            await writer.drain()
            await asyncio.sleep(0.5)  # 数据进入延迟线，连接已按旧配置建立
            # 保存期间切换目标与信任材料（改到 otherca 体系）
            await set_cfg(client, up=100, down=100, target=other_target,
                          tls_enabled=True, tls_server_name="receiver-tls",
                          tls_ca_pem=bad_ca)
            writer.write_eof()  # 旧连接继续沿旧配置（testca 目标）传完
            receipt_b = await asyncio.wait_for(reader.read(), 60)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            check("in-flight conn finishes on old saved config",
                  f"bytes={len(part1)}".encode() in receipt_b,
                  receipt_b.decode(errors="replace")[:160])
            old_conn = await find_conn(client, len(part1))
            check("in-flight conn snapshot kept old target/TLS material",
                  old_conn is not None and old_conn["tls"] is True
                  and old_conn["target"].endswith(TLS_PORT)
                  and old_conn["up_delay_ms"] == 800,
                  str(old_conn and {k: old_conn[k] for k in
                                    ("target", "tls", "up_delay_ms")}))
            # 之后的新连接走新配置（otherca 目标）并成功
            res = await upload(client, b"new-conn-new-cfg" * 512,
                               "new-cfg.bin")
            check("new conn uses newly saved config",
                  res.get("ok") is True, str(res)[:200])
            new_conn = await latest_history(client)
            check("new conn recorded against new target",
                  new_conn is not None and new_conn["target"].endswith(OTHER_PORT)
                  and new_conn["up_delay_ms"] == 100,
                  str(new_conn and {k: new_conn[k] for k in
                                    ("target", "up_delay_ms")}))

            # 13. 关闭 TLS：恢复原明文行为
            await set_cfg(client, up=100, down=100,
                          target=f"{TARGET_HOST}:{TARGET_PORT}",
                          tls_enabled=False)
            payload_plain = os.urandom(200 * 1024)
            res = await upload(client, payload_plain, "plain-again.bin")
            check("plaintext behavior restored after disabling TLS",
                  res.get("ok") is True
                  and hashlib.sha256(payload_plain).hexdigest()
                      in res.get("receipt", ""), str(res)[:200])
            plain_row = await latest_history(client)
            check("plaintext conn recorded as 明文 (tls=false)",
                  plain_row is not None and plain_row["tls"] is False,
                  str(plain_row and plain_row.get("tls")))

        await set_cfg(client, up=300, down=300)  # 恢复默认

    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s): {failures}")
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    asyncio.run(main())

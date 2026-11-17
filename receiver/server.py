"""本地示例接收端（模拟设备/平台侧服务）：

1. 连接建立后立即发送一行欢迎语；
2. 持续读取直到对端 EOF（TLS 为 close_notify / 明文为 TCP 半关闭）；
3. 返回收到的字节数和 SHA-256 作为回执，然后关闭连接。

TLS：设置环境变量 TLS_CERT 与 TLS_KEY（PEM 文件路径）后启用 TLS 监听；
不设置时保持原明文 TCP 行为。TLS 基于 ssl.SSLObject + MemoryBIO 自行驱动
（见 tlsio.py），确保回执先冲刷到网络再发 close_notify，不会被关闭动作丢弃。
"""
import asyncio
import hashlib
import os
import ssl

from tlsio import wrap_bio_tls_server

HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "9000"))
TLS_CERT = os.getenv("TLS_CERT", "")
TLS_KEY = os.getenv("TLS_KEY", "")
WELCOME = b"WELCOME tcp-delay-demo receiver; send data then half-close (EOF) to get the receipt\n"


async def handle_plain(reader: asyncio.StreamReader,
                       writer: asyncio.StreamWriter):
    await _serve(reader, writer, tls=False)


async def handle_tls(tcp_reader: asyncio.StreamReader,
                     tcp_writer: asyncio.StreamWriter,
                     ssl_ctx: ssl.SSLContext):
    # 握手失败（证书校验由对端负责，这里主要是协议层失败）即关闭
    try:
        reader, writer = await wrap_bio_tls_server(
            tcp_reader, tcp_writer, ssl_ctx)
    except Exception as exc:
        print(f"[receiver] TLS handshake failed: {exc}", flush=True)
        try:
            tcp_writer.close()
            await tcp_writer.wait_closed()
        except Exception:
            pass
        return
    try:
        await _serve(reader, writer, tls=True)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def _serve(reader: asyncio.StreamReader,
                 writer: asyncio.StreamWriter, *, tls: bool):
    peer = writer.get_extra_info("peername")
    print(f"[receiver] connection from {peer} tls={tls}", flush=True)
    try:
        writer.write(WELCOME)
        await writer.drain()
        h = hashlib.sha256()
        total = 0
        while True:
            try:
                chunk = await reader.read(65536)
            except ssl.SSLWantReadError:
                # BIO 层跨 TCP 段重组记录时的正常“暂无完整记录”，继续等
                await asyncio.sleep(0)
                continue
            if not chunk:
                break  # 对端 EOF（明文半关闭 / TLS close_notify）
            h.update(chunk)
            total += len(chunk)
        receipt = f"RECEIPT bytes={total} sha256={h.hexdigest()}\n"
        writer.write(receipt.encode())
        # 关键：drain 保证回执（TLS 下含 close_notify 前的应用数据）
        # 已进入网络栈，再做后续关闭
        await writer.drain()
        print(f"[receiver] {peer} -> {total} bytes, receipt sent", flush=True)
        if tls:
            # 发 close_notify（TCP 保持打开由对端关）；底层 BIO 实现保证
            # 先冲刷回执再发关闭告警
            writer.write_eof()
            await writer.drain()
    except (ConnectionError, OSError, ssl.SSLError) as exc:
        print(f"[receiver] {peer} error: {type(exc).__name__}: {exc}",
              flush=True)
    finally:
        if not tls:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


def build_server_ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=TLS_CERT, keyfile=TLS_KEY)
    return ctx


async def main():
    ssl_ctx = None
    if TLS_CERT and TLS_KEY:
        ssl_ctx = build_server_ssl_ctx()
        print(f"[receiver] TLS enabled, cert={TLS_CERT}", flush=True)
    else:
        print("[receiver] plaintext mode (TLS_CERT/TLS_KEY not set)", flush=True)

    # 持有连接任务的强引用，避免任务在完成前被事件循环 GC 回收
    tasks: set[asyncio.Task] = set()

    def cb(reader, writer):
        if ssl_ctx is None:
            task = asyncio.create_task(handle_plain(reader, writer))
        else:
            task = asyncio.create_task(handle_tls(reader, writer, ssl_ctx))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    server = await asyncio.start_server(cb, HOST, PORT)
    addrs = ", ".join(str(s.getsockname()) for s in server.sockets)
    print(f"[receiver] listening on {addrs}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

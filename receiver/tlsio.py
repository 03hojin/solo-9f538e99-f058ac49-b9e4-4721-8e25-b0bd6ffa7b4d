"""基于 ssl.SSLObject + MemoryBIO 的 TLS 流，支持单向半关闭。

asyncio 自带的 SSLProtocol 在 shutdown 时会把应用传输标记为关闭，并在收到
对端 close_notify 后直接关闭底层 TCP，无法表达本代理需要的语义：上行发完
EOF（TLS close_notify）后，下行仍要读到对端据此发出的回执。

这里用内存 BIO 自行驱动 TLS（客户端与服务端共用）：
* 所有 SSLObject 调用都在不含 await 的同步块内完成，借助事件循环的
  协程原子性避免并发访问；网络等待（tcp read / drain）放在同步块外。
* write_eof 只发送 close_notify，不关闭 TCP；接收循环继续解密对端数据，
  直到对端 close_notify（读返回 b""）才结束读侧，TCP 由业务侧最终关闭。
* 服务端读到对端 EOF 后不会自行关连接，业务可继续写回执，再 write_eof。
* 握手、证书链、主机名校验在连接建立阶段抛出，调用方在此之前不会
  创建任何转发泵，因此不会转发上传字节，也不存在明文回退路径。
"""
from __future__ import annotations

import asyncio
import ssl
from collections import deque

_SHUTDOWN_WAIT_TIMEOUT = 5.0  # 本端 shutdown 后等待对端关闭告警的兜底超时


class _BioTlsWriter:
    """对 asyncio.StreamWriter 接口的最小兼容实现（同步 write + 异步 drain）。"""

    def __init__(self, conn: "BioTlsConnection"):
        self._conn = conn

    def write(self, data: bytes):
        self._conn.write(data)

    async def drain(self):
        await self._conn.drain()

    def can_write_eof(self) -> bool:
        return True

    def write_eof(self):
        # TLS 单向半关闭：只发 close_notify，TCP 保持打开，下行继续可读
        self._conn.shutdown_write()

    def close(self):
        self._conn.close()

    async def wait_closed(self):
        await self._conn.wait_closed()

    def get_extra_info(self, name: str, default=None):
        if name == "ssl_object":
            return self._conn.ssl_object
        if name == "peername":
            return self._conn.tcp_writer.get_extra_info("peername", default)
        return default


class BioTlsConnection:
    def __init__(self, tcp_reader: asyncio.StreamReader,
                 tcp_writer: asyncio.StreamWriter,
                 ssl_ctx: ssl.SSLContext, server_hostname: str | None,
                 server_side: bool = False):
        self._in_bio = ssl.MemoryBIO()
        self._out_bio = ssl.MemoryBIO()
        self._ssl: ssl.SSLObject = ssl_ctx.wrap_bio(
            self._in_bio, self._out_bio, server_hostname=server_hostname,
            server_side=server_side)
        self._tcp_reader = tcp_reader
        self._tcp_writer = tcp_writer
        self._reader = asyncio.StreamReader(limit=1024 * 1024)
        self._closed = asyncio.Event()
        self._exc: BaseException | None = None
        self._shutting_down = False
        self._server_side = server_side
        self._pending_writes: deque[bytes] = deque()
        self._rx_task = asyncio.create_task(self._rx_loop(), name="bio-tls-rx")
        self.reader = self._reader
        self.writer = _BioTlsWriter(self)

    @property
    def ssl_object(self) -> ssl.SSLObject:
        return self._ssl

    @property
    def tcp_writer(self) -> asyncio.StreamWriter:
        return self._tcp_writer

    # ---- 写侧（SSLObject 调用同步；等待对端记录时通过 drain 异步重试）----

    def write(self, data: bytes):
        if not data:
            return
        try:
            self._ssl.write(data)  # MemoryBIO 自动扩容，不会抛 SSLWantWrite
        except ssl.SSLWantReadError:
            # TLS 1.3 下写可能要求先消费对端已到达的记录（先到的应用数据 /
            # KeyUpdate）。先同步排空 in BIO 已缓冲数据，仍不行则暂存，
            # 由 drain() 让出事件循环后由 rx 任务消费新记录再补写，避免
            # “本端等对端记录 / 对端等本端回复”的死锁。
            self._pump_buffered_appdata()
            try:
                self._ssl.write(data)
            except ssl.SSLWantReadError:
                self._pending_writes.append(data)
                return
        self._flush_out()

    async def drain(self):
        # 补写暂存数据：每次让出事件循环，rx 任务都有机会消费对端记录
        while self._pending_writes:
            self._pump_buffered_appdata()
            data = self._pending_writes[0]
            try:
                self._ssl.write(data)
            except ssl.SSLWantReadError:
                # 暂无对端记录可读：让出事件循环等 rx 任务，稍后重试
                await asyncio.sleep(0)
                continue
            self._pending_writes.popleft()
            self._flush_out()
        await self._tcp_writer.drain()

    def _pump_buffered_appdata(self):
        """同步取出 in BIO 中所有已缓冲的应用数据，喂给应用层 StreamReader。"""
        while True:
            try:
                chunk = self._ssl.read(65536)
            except ssl.SSLWantReadError:
                return
            except ssl.SSLZeroReturnError:
                # 对端已发 close_notify：通知读侧 EOF
                self._reader.feed_eof()
                return
            if not chunk:
                return
            self._reader.feed_data(chunk)

    def _try_flush_pending(self):
        """读到对端新记录后调用：尝试补写暂存数据，不成功则留给 drain()。"""
        while self._pending_writes:
            try:
                self._ssl.write(self._pending_writes[0])
            except ssl.SSLWantReadError:
                self._pump_buffered_appdata()
                return
            self._pending_writes.popleft()
        if not self._pending_writes:
            self._flush_out()

    def shutdown_write(self):
        """发送 close_notify 通知对端上行 EOF；不等待对端关闭，不阻断下行。

        用底层 _SSLSocket.shutdown()（而非 SSLObject.unwrap）：前者把
        close_notify 写入 out BIO 后以 WantRead 结束，SSLObject 仍可继续
        读取对端后续应用数据；后者会进入 UNWRAPPED 终态。"""
        if self._shutting_down:
            return
        self._shutting_down = True
        # 暂存写应由调用方先 await drain() 冲刷；这里再同步尝试一次
        self._pump_buffered_appdata()
        for data in list(self._pending_writes):
            try:
                self._ssl.write(data)
                self._pending_writes.popleft()
            except ssl.SSLWantReadError:
                break
        try:
            self._ssl._sslobj.shutdown()
        except ssl.SSLWantReadError:
            pass  # close_notify 已在 out BIO；对端回包由接收循环处理
        except ssl.SSLWantWriteError:
            pass  # 自动扩容 BIO 下不会发生，兜底继续 flush
        self._flush_out()

    def close(self):
        if not self._tcp_writer.is_closing():
            self._tcp_writer.close()

    async def wait_closed(self):
        await self._closed.wait()

    # ---- 握手与接收循环 ----

    async def _handshake(self):
        # 标准 BIO 握手循环：反复推进 do_handshake；WantRead 时读一段 TCP
        # 喂入 in BIO（服务端的首次 ClientHello、客户端的 ServerHello 等），
        # 喂入后立即回到 do_handshake，不做额外阻塞读，避免握手记录被
        # “多读一次”的 TCP EOF/重置误判为截断。
        while True:
            try:
                self._ssl.do_handshake()
                self._flush_out()
                await self._tcp_writer.drain()
                return
            except ssl.SSLWantReadError:
                self._flush_out()
                await self._tcp_writer.drain()
                await self._read_tcp_into_bio()
            except ssl.SSLWantWriteError:
                self._flush_out()
                await self._tcp_writer.drain()

    def _flush_out(self):
        pending = self._out_bio.read()
        if pending:
            self._tcp_writer.write(pending)

    async def _read_tcp_into_bio(self) -> bytes:
        data = await self._tcp_reader.read(65536)
        if not data:
            if self._shutting_down:
                return b""  # 本端已发 close_notify，对端 TCP FIN 视为干净结束
            raise ssl.SSLError(
                "TLS connection terminated without close_notify (truncated?)")
        self._in_bio.write(data)
        return data

    async def _rx_loop(self):
        peer_closed_clean = False
        try:
            await self._handshake()
            while not peer_closed_clean:
                # 排空 in BIO：一次 TCP 读可能含多条 TLS 记录，一条应用
                # 记录也可能跨多个 TCP 段。WantRead 时若 pending()>0 说明
                # BIO 里还有已缓冲记录，继续取；否则去读更多 TCP。
                while True:
                    try:
                        chunk = self._ssl.read(65536)
                    except ssl.SSLWantReadError:
                        if self._ssl.pending() > 0:
                            continue
                        break
                    except ssl.SSLZeroReturnError:
                        chunk = b""  # 对端 close_notify
                    if not chunk:
                        peer_closed_clean = True
                        break
                    self._reader.feed_data(chunk)
                self._flush_out()
                if peer_closed_clean:
                    break
                await self._tcp_writer.drain()
                if self._shutting_down:
                    # 本端已发 close_notify：对端回关闭告警或 FIN 即收尾，
                    # 超时兜底，避免对端无响应时任务永久挂起
                    try:
                        data = await asyncio.wait_for(
                            self._tcp_reader.read(65536),
                            timeout=_SHUTDOWN_WAIT_TIMEOUT)
                    except asyncio.TimeoutError:
                        break
                    if not data:
                        break  # 对端 TCP FIN，干净结束
                    self._in_bio.write(data)
                else:
                    await self._read_tcp_into_bio()
                # 读到新对端记录后，尝试同步补写此前暂存的数据
                self._try_flush_pending()
            self._reader.feed_eof()
        except BaseException as exc:  # 校验失败/截断/连接错误都送达读侧
            self._exc = exc
            if not self._reader.at_eof():
                self._reader.set_exception(exc)
        finally:
            self._closed.set()
            try:
                self._flush_out()
            except Exception:
                pass
            # 仅在出错或本端也已完成 shutdown 时关闭 TCP；正常半关闭
            # （对端 EOF、本端还要发回执）保持连接，由业务写完后 close()
            if self._exc is not None or self._shutting_down:
                self.close()


async def open_bio_tls_connection(host: str, port: int,
                                  ssl_ctx: ssl.SSLContext,
                                  server_hostname: str | None
                                  ) -> tuple[asyncio.StreamReader, _BioTlsWriter]:
    """建立明文 TCP 后在其上完成 TLS 握手（客户端）；失败时关闭 TCP 并抛错。"""
    tcp_reader, tcp_writer = await asyncio.open_connection(host, port)
    conn = BioTlsConnection(tcp_reader, tcp_writer, ssl_ctx, server_hostname)
    try:
        await asyncio.wait_for(_wait_handshake(conn), timeout=15.0)
    except BaseException:
        conn.close()
        conn._rx_task.cancel()
        await asyncio.gather(conn._rx_task, return_exceptions=True)
        raise
    return conn.reader, conn.writer


async def wrap_bio_tls_server(tcp_reader: asyncio.StreamReader,
                              tcp_writer: asyncio.StreamWriter,
                              ssl_ctx: ssl.SSLContext
                              ) -> tuple[asyncio.StreamReader, _BioTlsWriter]:
    """在已接受的明文 TCP 上完成服务端 TLS 握手。"""
    conn = BioTlsConnection(tcp_reader, tcp_writer, ssl_ctx, None,
                            server_side=True)
    try:
        await asyncio.wait_for(_wait_handshake(conn), timeout=15.0)
    except BaseException:
        conn.close()
        conn._rx_task.cancel()
        await asyncio.gather(conn._rx_task, return_exceptions=True)
        raise
    return conn.reader, conn.writer


async def _wait_handshake(conn: BioTlsConnection):
    """等待 rx 任务完成握手：协商出 cipher 即成功；异常或关闭即失败。"""
    while True:
        if conn._exc is not None:
            raise conn._exc
        if conn.ssl_object.cipher() is not None:
            return
        if conn._rx_task.done() or conn._closed.is_set():
            raise conn._exc or ssl.SSLError("TLS handshake interrupted")
        await asyncio.sleep(0.005)

"""FastAPI 应用：代理配置、连接统计、上传试传、网页。"""
from __future__ import annotations

import asyncio
import os
import re
import ssl
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .engine import DelayProxy, ProxyConfig

STATIC_DIR = Path(__file__).resolve().parent / "static"
UPLOAD_CHUNK = 256 * 1024
# 容器内由 certs-init 生成的测试 CA（只读挂载）；本地裸跑时目录可不存在
TEST_CA_DIR = Path(os.getenv("TEST_CA_DIR", "/certs"))
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----"
)


def _env_config() -> ProxyConfig:
    return ProxyConfig(
        listen_host=os.getenv("LISTEN_HOST", "0.0.0.0"),
        listen_port=int(os.getenv("LISTEN_PORT", "7000")),
        target_host=os.getenv("TARGET_HOST", "127.0.0.1"),
        target_port=int(os.getenv("TARGET_PORT", "9000")),
        up_delay_ms=float(os.getenv("UP_DELAY_MS", "300")),
        down_delay_ms=float(os.getenv("DOWN_DELAY_MS", "300")),
        tls_enabled=os.getenv("TLS_ENABLED", "false").lower() in ("1", "true", "yes", "on"),
        tls_server_name=os.getenv("TLS_SERVER_NAME", ""),
        tls_ca_pem=os.getenv("TLS_CA_PEM", ""),
    )


proxy = DelayProxy(_env_config())


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await proxy.apply_config(proxy.cfg)  # 启动监听器
    yield
    await proxy.shutdown()


app = FastAPI(title="TCP Delay Proxy", lifespan=lifespan)


class ConfigIn(BaseModel):
    listen_host: str = "0.0.0.0"
    listen_port: int = Field(ge=1, le=65535)
    target_host: str = Field(min_length=1)
    target_port: int = Field(ge=1, le=65535)
    up_delay_ms: float = Field(ge=0, le=3_600_000)
    down_delay_ms: float = Field(ge=0, le=3_600_000)
    tls_enabled: bool = False
    tls_server_name: str = ""
    tls_ca_pem: str = ""


def _validate_tls_materials(cfg: ProxyConfig) -> str | None:
    """保存前校验 TLS 材料。返回错误信息；None 表示通过。

    * 未启用 TLS：CA PEM 若填写也必须是合法 PEM（避免启用时才发现坏材料），
      但不强制要求填写——保留原明文行为。
    * 启用 TLS：服务端名称必填且格式合法，CA PEM 必填且必须能被 SSL 解析为
      至少一张 X.509 证书（含证书链 PEM 的逐张解析校验）。
    """
    ca_pem = cfg.tls_ca_pem.strip()
    if ca_pem:
        blocks = _PEM_CERT_RE.findall(ca_pem)
        if not blocks:
            return "受信 CA PEM 中未找到 PEM 格式证书（-----BEGIN CERTIFICATE-----）"
        try:
            # 用严格校验上下文实际加载；任何一张证书/链材料非法都会抛错
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cadata=ca_pem)
            # 再逐张确认 PEM 块都能被 DER 解码（防止夹带噪声文本被忽略）
            for block in blocks:
                ssl.PEM_cert_to_DER_cert(block)
        except Exception as exc:
            return f"受信 CA PEM 无法解析为受信证书：{type(exc).__name__}: {exc}"
    if cfg.tls_enabled:
        name = cfg.tls_server_name.strip()
        if not name:
            return "启用 TLS 时必须填写服务端名称（SNI / 证书主机名校验名）"
        if not _HOSTNAME_RE.match(name):
            return f"服务端名称格式不合法：{name!r}"
        if not ca_pem:
            return "启用 TLS 时必须粘贴至少一张受信 CA 的 PEM 证书"
    return None


@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/config")
async def get_config():
    snap = proxy.snapshot()
    return {k: snap[k] for k in ("config", "listening", "listen_error")}


@app.post("/api/config")
async def set_config(cfg: ConfigIn):
    new_cfg = ProxyConfig(**cfg.model_dump())
    new_cfg.tls_server_name = new_cfg.tls_server_name.strip()
    new_cfg.tls_ca_pem = new_cfg.tls_ca_pem.strip()
    # 保存前校验证书材料；失败直接 400，不调用 apply_config -> 原配置完整保留
    err = _validate_tls_materials(new_cfg)
    if err is not None:
        raise HTTPException(400, err)
    await proxy.apply_config(new_cfg)
    snap = proxy.snapshot()
    return {"ok": snap["listening"],
            **{k: snap[k] for k in ("config", "listening", "listen_error")}}


@app.get("/api/test-cas")
async def test_cas():
    """列出随容器生成的测试 CA，供网页一键填充信任材料试传。"""
    out = []
    if TEST_CA_DIR.is_dir():
        for p in sorted(TEST_CA_DIR.glob("*.ca.pem")):
            try:
                out.append({"name": p.name, "pem": p.read_text(encoding="utf-8")})
            except OSError:
                continue
    return {"ca_dir": str(TEST_CA_DIR), "cas": out}


@app.get("/api/connections")
async def connections():
    return proxy.snapshot()


@app.post("/api/history/clear")
async def clear_history():
    proxy.history.clear()
    return {"ok": True}


async def _read_to_eof(reader: asyncio.StreamReader) -> bytes:
    parts = []
    while True:
        data = await reader.read(65536)
        if not data:
            return b"".join(parts)
        parts.append(data)


@app.post("/api/test-upload")
async def test_upload(file: UploadFile):
    """把上传的文件经本代理转发到目标：先读欢迎行，发完文件后半关闭，
    再读回执直到 EOF。整条路径都经过延迟代理，等同真实设备链路。"""
    snap = proxy.snapshot()
    if not snap["listening"]:
        raise HTTPException(503, f"proxy listener not running: {snap['listen_error']}")
    cfg = proxy.cfg
    delay_s = (cfg.up_delay_ms + cfg.down_delay_ms) / 1000.0
    result: dict = {"file_name": file.filename, "bytes_sent": 0, "ok": False}
    writer = None
    t0 = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", cfg.listen_port), timeout=15)
        # 目标（示例接收端）先发的欢迎行；自定义目标可能不发，探测失败不阻塞上传
        try:
            welcome = await asyncio.wait_for(reader.readline(),
                                             timeout=max(5.0, delay_s + 5))
            result["welcome"] = welcome.decode("utf-8", "replace").strip()
        except Exception:
            result["welcome"] = None
        while True:
            chunk = await file.read(UPLOAD_CHUNK)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
            result["bytes_sent"] += len(chunk)
        # 半关闭：目标读到 EOF 后才返回回执
        if writer.can_write_eof():
            writer.write_eof()
        else:
            writer.close()
        receipt = await asyncio.wait_for(_read_to_eof(reader),
                                         timeout=max(120.0, 2 * delay_s + 60))
        result["receipt"] = receipt.decode("utf-8", "replace").strip()
        # 空回执不得报成功：TLS 握手失败时代理会直接断开，走到的是异常分支；
        # 这里再兜底拦截“连接结束但没有任何回执”的情况
        if receipt.strip():
            result["ok"] = True
        else:
            result["error"] = "target closed connection without any receipt"
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        # 附上代理侧记录的目标连接失败原因（握手/证书链/主机名校验等）
        snap = proxy.snapshot()
        recent = snap["history"][:1] + snap["active"]
        for c in recent:
            if c.get("error"):
                result["proxy_error"] = c["error"]
                result["proxy_connection_id"] = c["id"]
                break
    finally:
        result["duration_ms"] = round((time.monotonic() - t0) * 1000, 1)
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
        await file.close()
    return result

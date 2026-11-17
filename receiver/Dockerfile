FROM python:3.12-slim

WORKDIR /app
COPY server.py tlsio.py ./

# 明文默认 9000；compose 中 TLS 实例用 9443 / 9444（由 PORT 指定）
EXPOSE 9000 9443 9444
CMD ["python", "server.py"]

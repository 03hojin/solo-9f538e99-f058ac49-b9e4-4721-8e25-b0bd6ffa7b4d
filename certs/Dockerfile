# 仅用 openssl 生成测试 CA/证书的一次性 init 容器
FROM alpine:3.20
RUN apk add --no-cache openssl
WORKDIR /certs
COPY gen-test-certs.sh /gen-test-certs.sh
RUN chmod +x /gen-test-certs.sh
CMD ["/gen-test-certs.sh", "/certs"]

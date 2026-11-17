#!/bin/sh
# 生成自测用测试 CA 与接收端证书（仅用于本地/容器内测试，勿用于生产）。
#
# 输出目录（$1，默认 /certs）：
#   testca.ca.pem / testca.key.pem        测试 CA（网页默认受信材料）
#   receiver.full.pem / receiver.key.pem  由 testca 签发的接收端证书（含链）
#   otherca.ca.pem / otherca.key.pem      另一套独立 CA（用于“不信任”试传）
#   other-receiver.full.pem / .key.pem    由 otherca 签发的接收端证书（含链）
#
# 幂等：全部文件已存在时直接退出。
set -eu

OUT_DIR="${1:-/certs}"
mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

if [ -f testca.ca.pem ] && [ -f otherca.ca.pem ] \
   && [ -f receiver.full.pem ] && [ -f other-receiver.full.pem ]; then
  echo "[gen-certs] all test materials already exist in $OUT_DIR, skip"
  exit 0
fi

DAYS=3650
# 容器服务名与本地裸跑地址全部列入 SAN，主机名校验可直接用这些名称
SAN="DNS:receiver-tls,DNS:receiver,DNS:localhost,IP:127.0.0.1"

make_ca() {
  name="$1"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$name.key.pem" 2>/dev/null
  openssl req -new -x509 -key "$name.key.pem" -days "$DAYS" -sha256 \
    -subj "/CN=Local Test CA ($name)" -out "$name.ca.pem" 2>/dev/null
}

make_leaf() {
  ca="$1"; leaf="$2"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$leaf.key.pem" 2>/dev/null
  openssl req -new -key "$leaf.key.pem" \
    -subj "/CN=receiver-tls.local" -out "$leaf.csr" 2>/dev/null
  openssl x509 -req -in "$leaf.csr" -CA "$ca.ca.pem" -CAkey "$ca.key.pem" \
    -CAcreateserial -days "$DAYS" -sha256 -extfile "$EXT" -out "$leaf.crt" 2>/dev/null
  # fullchain = 叶子证书 + 签发 CA，模拟带链下发
  cat "$leaf.crt" "$ca.ca.pem" > "$leaf.full.pem"
  rm -f "$leaf.csr" "$leaf.crt" "$ca.srl" "$ca.ca.srl"
}

EXT="$(mktemp)"
printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$SAN" > "$EXT"

make_ca testca
make_leaf testca receiver
make_ca otherca
make_leaf otherca other-receiver

rm -f "$EXT"
chmod 644 ./*.pem
echo "[gen-certs] generated test CAs and receiver certs in $OUT_DIR"
ls -1 "$OUT_DIR"

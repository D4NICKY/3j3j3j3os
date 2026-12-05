#!/usr/bin/env bash
set -euo pipefail

OUT_FILE="${OUT_FILE:-masque-clash.yaml}"
API_BASE="https://api.cloudflareclient.com/v0a4471"
SNI_DEFAULT="${SNI_DEFAULT:-4pda.to}"
SERVER_DEFAULT="${SERVER_DEFAULT:-162.159.198.2}"

for cmd in curl openssl jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Ошибка: не найдена утилита '$cmd'" >&2
    exit 1
  fi
done

if [[ -r /dev/tty ]]; then
  printf "Введите JWT токен Zero Trust: " > /dev/tty
  read -rs JWT_TOKEN < /dev/tty
  printf "\n" > /dev/tty
else
  printf "Введите JWT токен Zero Trust: " >&2
  read -rs JWT_TOKEN
  printf "\n" >&2
fi

JWT_TOKEN="$(printf '%s' "$JWT_TOKEN" | tr -d '[:space:]')"
if [[ -z "$JWT_TOKEN" ]]; then
  echo "Ошибка: пустой JWT токен" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Генерируем пару ключей ECDSA P-256 (secp256r1)
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP_DIR/priv.pem" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$TMP_DIR/priv.pem" -outform DER -out "$TMP_DIR/priv_pkcs8.der"
openssl ec -in "$TMP_DIR/priv.pem" -pubout -outform DER -out "$TMP_DIR/pub_spki.der" 2>/dev/null

PRIV_KEY_B64="$(base64 -w 0 "$TMP_DIR/priv_pkcs8.der" 2>/dev/null || base64 "$TMP_DIR/priv_pkcs8.der" | tr -d '\n')"
PUB_KEY_B64="$(base64 -w 0 "$TMP_DIR/pub_spki.der" 2>/dev/null || base64 "$TMP_DIR/pub_spki.der" | tr -d '\n')"

REG_PAYLOAD="$(jq -n \
  --arg key "$PUB_KEY_B64" \
  --arg jwt "$JWT_TOKEN" \
  '{
    key: $key,
    install_id: "",
    fcm_token: "",
    tos: "2024-01-01T00:00:00.000Z",
    type: "Android",
    locale: "en_US",
    jwt: $jwt
  }')"

# 2. Регистрация по JWT
REG_RESP="$(curl -fsS -X POST "${API_BASE}/reg" \
  -H "User-Agent: okhttp/3.12.1" \
  -H "CF-Client-Version: a-6.30-3596" \
  -H "Content-Type: application/json; charset=UTF-8" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -d "$REG_PAYLOAD")"

DEVICE_ID="$(printf '%s' "$REG_RESP" | jq -r '.id // empty')"
ACCESS_TOKEN="$(printf '%s' "$REG_RESP" | jq -r '.token // .account.token // empty')"

if [[ -z "$DEVICE_ID" || -z "$ACCESS_TOKEN" ]]; then
  echo "Ошибка: не удалось получить id или token из ответа /reg" >&2
  exit 1
fi

# 3. Включаем MASQUE (secp256r1)
ENROLL_RESP="$(curl -fsS -X PATCH "${API_BASE}/reg/${DEVICE_ID}" \
  -H "User-Agent: okhttp/3.12.1" \
  -H "CF-Client-Version: a-6.30-3596" \
  -H "Content-Type: application/json; charset=UTF-8" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -d '{"key_type":"secp256r1","tunnel_type":"masque"}')"

IPV4_ADDR="$(printf '%s' "$ENROLL_RESP" | jq -r '.config.interface.addresses.v4 // .config.interface.addresses.v4 // "172.16.0.2"')"
IPV6_ADDR="$(printf '%s' "$ENROLL_RESP" | jq -r '.config.interface.addresses.v6 // "2606:4700:110:89c2:d022:2bf5:74b:3ba9"')"

# 4. Формируем YAML
cat <<EOF > "$OUT_FILE"
msq: &msq
  type: masque
  private-key: ${PRIV_KEY_B64}
  public-key: ${PUB_KEY_B64}
  ip: ${IPV4_ADDR}
  ipv6: ${IPV6_ADDR}
  mtu: 1280
  udp: true
  remote-dns-resolve: true
  dns: [1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001]

proxies:
- name: "MASQUE"
  server: ${SERVER_DEFAULT}
  port: 443
  sni: ${SNI_DEFAULT}
  <<: *msq
- name: "MASQUE h2"
  server: ${SERVER_DEFAULT}
  port: 443
  sni: ${SNI_DEFAULT}
  network: h2
  <<: *msq

proxy-groups:
- name: WARP
  type: select
  icon: https://www.vectorlogo.zone/logos/cloudflare/cloudflare-icon.svg
  proxies:
    - "MASQUE"
    - "MASQUE h2"
  url: 'http://speed.cloudflare.com/'
  interval: 300
rules:
- MATCH,WARP
EOF

chmod 600 "$OUT_FILE"
cat "$OUT_FILE"

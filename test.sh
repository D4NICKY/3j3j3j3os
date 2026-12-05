#!/usr/bin/env bash
set -euo pipefail

JWT_TOKEN="${WARP_JWT:-${1:-}}"
DEVICE_NAME="${2:-}"
OUT_FILE="${OUT_FILE:-masque_zerotrust.json}"
API_BASE="https://api.cloudflareclient.com/v0a4471"

if [[ -z "$JWT_TOKEN" ]]; then
  echo "Использование: WARP_JWT='<jwt>' $0 [device_name]" >&2
  exit 1
fi

for cmd in curl openssl jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Ошибка: не найдена утилита '$cmd'" >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Генерируем пару ключей ECDSA P-256 (secp256r1)
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP_DIR/priv.pem" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$TMP_DIR/priv.pem" -outform PEM -out "$TMP_DIR/priv_pkcs8.pem"
openssl pkcs8 -topk8 -nocrypt -in "$TMP_DIR/priv.pem" -outform DER -out "$TMP_DIR/priv_pkcs8.der"
openssl ec -in "$TMP_DIR/priv.pem" -pubout -outform DER -out "$TMP_DIR/pub_spki.der" 2>/dev/null

PRIV_PEM="$(cat "$TMP_DIR/priv_pkcs8.pem")"
PRIV_DER_B64="$(base64 -w 0 "$TMP_DIR/priv_pkcs8.der" 2>/dev/null || base64 "$TMP_DIR/priv_pkcs8.der" | tr -d '\n')"
PUB_SPKI_B64="$(base64 -w 0 "$TMP_DIR/pub_spki.der" 2>/dev/null || base64 "$TMP_DIR/pub_spki.der" | tr -d '\n')"

REG_PAYLOAD="$(jq -n \
  --arg key "$PUB_SPKI_B64" \
  --arg jwt "$JWT_TOKEN" \
  --arg name "$DEVICE_NAME" \
  '{
    key: $key,
    install_id: "",
    fcm_token: "",
    tos: "2024-01-01T00:00:00.000Z",
    type: "Android",
    locale: "en_US",
    jwt: $jwt
  } + (if $name != "" then {name: $name} else {} end)')"

# 2. Регистрация по JWT-токену Zero Trust
REG_RESP="$(curl -fsS -X POST "${API_BASE}/reg" \
  -H "User-Agent: okhttp/3.12.1" \
  -H "CF-Client-Version: a-6.30-3596" \
  -H "Content-Type: application/json; charset=UTF-8" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -d "$REG_PAYLOAD")"

DEVICE_ID="$(printf '%s' "$REG_RESP" | jq -r '.id // empty')"
ACCESS_TOKEN="$(printf '%s' "$REG_RESP" | jq -r '.token // .account.token // empty')"

if [[ -z "$DEVICE_ID" || -z "$ACCESS_TOKEN" ]]; then
  echo "Ошибка: не удалось получить id или token из ответа /reg:" >&2
  printf '%s\n' "$REG_RESP" | jq . >&2 || printf '%s\n' "$REG_RESP" >&2
  exit 1
fi

# 3. Перевод регистрации в режим MASQUE (secp256r1)
ENROLL_RESP="$(curl -fsS -X PATCH "${API_BASE}/reg/${DEVICE_ID}" \
  -H "User-Agent: okhttp/3.12.1" \
  -H "CF-Client-Version: a-6.30-3596" \
  -H "Content-Type: application/json; charset=UTF-8" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -d '{"key_type":"secp256r1","tunnel_type":"masque"}')"

# 4. Сохраняем результат
jq -n \
  --arg id "$DEVICE_ID" \
  --arg access_token "$ACCESS_TOKEN" \
  --arg priv_der_b64 "$PRIV_DER_B64" \
  --arg priv_pem "$PRIV_PEM" \
  --arg pub_spki_b64 "$PUB_SPKI_B64" \
  --argjson reg "$REG_RESP" \
  --argjson enroll "$ENROLL_RESP" \
  '($enroll.config // $reg.config // {}) as $cfg |
   {
     id: $id,
     access_token: $access_token,
     private_key_der_b64: $priv_der_b64,
     private_key_pem: $priv_pem,
     public_key_spki_b64: $pub_spki_b64,
     ipv4: ($cfg.interface.addresses.v4 // null),
     ipv6: ($cfg.interface.addresses.v6 // null),
     config: $cfg,
     raw_enroll: $enroll
   }' > "$OUT_FILE"

chmod 600 "$OUT_FILE"

echo "Готово. Сохранено в $OUT_FILE"
jq -r '"Device ID: \(.id)\nIPv4: \(.ipv4 // "-") | IPv6: \(.ipv6 // "-")\nPrivate Key (Base64 DER): \(.private_key_der_b64)"' "$OUT_FILE"

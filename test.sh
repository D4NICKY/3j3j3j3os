#!/usr/bin/env bash
set -euo pipefail

API_BASE="https://api.cloudflareclient.com/v0a2158"

for cmd in curl openssl jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Ошибка: не найдена утилита '$cmd'" >&2
    exit 1
  fi
done

if [[ -r /dev/tty ]]; then
  printf "Вставьте JWT токен Zero Trust и нажмите Enter: " > /dev/tty
  IFS= read -r JWT_TOKEN < /dev/tty
  printf "\n" > /dev/tty
else
  printf "Вставьте JWT токен Zero Trust и нажмите Enter: " >&2
  IFS= read -r JWT_TOKEN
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
TOS_NOW="$(date -u +"%Y-%m-%dT%H:%M:%S.000Z")"

# Тело запроса без лишнего поля "jwt" внутри JSON
REG_PAYLOAD="$(jq -n \
  --arg key "$PUB_KEY_B64" \
  --arg tos "$TOS_NOW" \
  '{
    key: $key,
    install_id: "",
    fcm_token: "",
    tos: $tos,
    model: "Android",
    type: "Android",
    locale: "en_US"
  }')"

# 2. Регистрация устройства по Zero Trust JWT в заголовке Authorization
REG_CODE="$(curl -sS -o "$TMP_DIR/reg.json" -w "%{http_code}" -X POST "${API_BASE}/reg" \
  -H "User-Agent: okhttp/3.12.1" \
  -H "CF-Client-Version: a-6.10-2158" \
  -H "Content-Type: application/json; charset=UTF-8" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -d "$REG_PAYLOAD")"

REG_RESP="$(cat "$TMP_DIR/reg.json")"

if [[ "$REG_CODE" -lt 200 || "$REG_CODE" -ge 300 ]]; then
  echo "Ошибка регистрации (HTTP $REG_CODE):" >&2
  echo "$REG_RESP" >&2
  exit 1
fi

DEVICE_ID="$(printf '%s' "$REG_RESP" | jq -r '.id // .result.id // empty')"
ACCESS_TOKEN="$(printf '%s' "$REG_RESP" | jq -r '.token // .result.token // .account.token // empty')"

if [[ -z "$DEVICE_ID" || -z "$ACCESS_TOKEN" ]]; then
  echo "Ошибка: сервер не вернул id или access_token:" >&2
  echo "$REG_RESP" >&2
  exit 1
fi

# 3. Переключение туннеля в режим MASQUE (secp256r1)
ENROLL_CODE="$(curl -sS -o "$TMP_DIR/enroll.json" -w "%{http_code}" -X PATCH "${API_BASE}/reg/${DEVICE_ID}" \
  -H "User-Agent: okhttp/3.12.1" \
  -H "CF-Client-Version: a-6.10-2158" \
  -H "Content-Type: application/json; charset=UTF-8" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -d '{"key_type":"secp256r1","tunnel_type":"masque"}')"

ENROLL_RESP="$(cat "$TMP_DIR/enroll.json")"

if [[ "$ENROLL_CODE" -lt 200 || "$ENROLL_CODE" -ge 300 ]]; then
  echo "Ошибка активации MASQUE (HTTP $ENROLL_CODE):" >&2
  echo "$ENROLL_RESP" >&2
  exit 1
fi

# Проверка, что сервер реально вернул сетевую конфигурацию (не пустышка)
SERVER_IP4="$(printf '%s' "$ENROLL_RESP" | jq -r '.config.interface.addresses.v4 // .result.config.interface.addresses.v4 // empty')"
if [[ -z "$SERVER_IP4" ]]; then
  echo "Ошибка: MASQUE не подтверждён сервером (нет IPv4 в ответе):" >&2
  echo "$ENROLL_RESP" >&2
  exit 1
fi

# 4. Выводим только подтверждённые ключи
printf "private-key: %s\n" "$PRIV_KEY_B64"
printf "public-key: %s\n" "$PUB_KEY_B64"

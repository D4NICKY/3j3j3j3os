#!/usr/bin/env bash
#
# extract_jwt_private_key.sh
#
# Извлекает значение поля "private_key" (или произвольного указанного поля)
# из payload JWT-токена (например, токена устройства Cloudflare Zero Trust WARP).
#
# JWT состоит из трёх частей, разделённых точками:
#   header.payload.signature
# Каждая часть — это Base64URL-encoded JSON. Скрипт декодирует payload
# и достаёт из него нужное поле через jq.
#
# Использование:
#   ./extract_jwt_private_key.sh "<JWT_TOKEN>"
#   ./extract_jwt_private_key.sh "<JWT_TOKEN>" "other_field_name"
#   cat token.txt | ./extract_jwt_private_key.sh -
#
# Требуется: jq (установить: apt-get install jq / brew install jq)

set -euo pipefail

FIELD="${2:-private_key}"

if [[ $# -lt 1 ]]; then
  echo "Использование: $0 <jwt_token|-> [имя_поля]" >&2
  exit 1
fi

if [[ "$1" == "-" ]]; then
  JWT="$(cat -)"
else
  JWT="$1"
fi

# Убираем возможные пробелы/переводы строк
JWT="$(echo -n "$JWT" | tr -d '[:space:]')"

if ! command -v jq >/dev/null 2>&1; then
  echo "Ошибка: требуется утилита jq. Установите её (например, apt-get install -y jq)." >&2
  exit 1
fi

# Разбиваем токен на части
IFS='.' read -r HEADER_B64 PAYLOAD_B64 SIGNATURE_B64 <<< "$JWT"

if [[ -z "${PAYLOAD_B64:-}" ]]; then
  echo "Ошибка: не удалось распарсить JWT — ожидается формат header.payload.signature" >&2
  exit 1
fi

# Функция для корректного base64url-декодирования (с дополнением padding)
b64url_decode() {
  local input="$1"
  # Заменяем base64url символы на стандартные base64
  input="${input//-/+}"
  input="${input//_/\/}"
  # Добавляем недостающий padding
  local mod4=$(( ${#input} % 4 ))
  if [[ $mod4 -eq 2 ]]; then
    input="${input}=="
  elif [[ $mod4 -eq 3 ]]; then
    input="${input}="
  fi
  echo -n "$input" | base64 -d 2>/dev/null
}

PAYLOAD_JSON="$(b64url_decode "$PAYLOAD_B64")"

if [[ -z "$PAYLOAD_JSON" ]]; then
  echo "Ошибка: не удалось декодировать payload токена" >&2
  exit 1
fi

# Выводим весь payload для контекста (в stderr, чтобы не мешать основному выводу)
echo "---- Полный payload токена ----" >&2
echo "$PAYLOAD_JSON" | jq '.' >&2 2>/dev/null || echo "$PAYLOAD_JSON" >&2
echo "--------------------------------" >&2

# Пытаемся достать нужное поле
VALUE="$(echo "$PAYLOAD_JSON" | jq -r --arg f "$FIELD" '.[$f] // empty' 2>/dev/null || true)"

if [[ -z "$VALUE" ]]; then
  echo "Поле '$FIELD' не найдено в payload токена." >&2
  exit 2
fi

echo "$VALUE"

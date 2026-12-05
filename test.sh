#!/usr/bin/env bash
#
# test.sh
#
# Запуск:  bash test.sh "<team_jwt>"   (chmod +x не нужен)
#
# Ожидает, что бинарник usque уже лежит рядом со скриптом (файл "usque"
# в той же папке, добавленный в проект/репозиторий). Ничего не собирает
# и не ставит Go — только:
#   1) проверяет, что ./usque и jq на месте
#   2) запускает usque register --jwt <jwt>
#   3) печатает private_key и остальные поля из config.json
#
# usque: https://github.com/Diniboy1123/usque

set -euo pipefail

JWT="${1:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
USQUE_BIN="$SCRIPT_DIR/usque"
CONFIG_FILE="$SCRIPT_DIR/config.json"

if [[ -z "$JWT" ]]; then
  echo "Использование: bash $0 \"<team_jwt>\"" >&2
  exit 1
fi

have() { command -v "$1" >/dev/null 2>&1; }

if [[ ! -f "$USQUE_BIN" ]]; then
  echo "Не найден бинарник usque: $USQUE_BIN" >&2
  echo "Положите файл 'usque' (скачанный или собранный) рядом с этим скриптом." >&2
  exit 1
fi

# На случай если git не сохранил бит исполнения при клонировании
chmod +x "$USQUE_BIN" 2>/dev/null || true

if ! have jq; then
  echo "Не найден jq. Установите: sudo apt-get install -y jq" >&2
  exit 1
fi

echo "[*] Регистрирую устройство..." >&2
"$USQUE_BIN" register --jwt "$JWT" -c "$CONFIG_FILE"

if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "config.json не создан, проверьте вывод usque выше." >&2
  exit 1
fi

PRIVATE_KEY="$(jq -r '.private_key // empty' "$CONFIG_FILE")"
PUB_KEY="$(jq -r '.endpoint_pub_key // empty' "$CONFIG_FILE")"
ACCESS_TOKEN="$(jq -r '.access_token // empty' "$CONFIG_FILE")"

echo
echo "=== Готово ==="
echo "config file:       $CONFIG_FILE"
echo "private_key:       $PRIVATE_KEY"
echo "endpoint_pub_key:  $PUB_KEY"
echo "access_token:      $ACCESS_TOKEN"

#!/usr/bin/env bash
#
# test.sh
#
# Полностью автоматизирует получение private_key через usque:
#   ./test.sh "<team_jwt>"
#
# Делает по порядку:
#   1) ставит Go, если его нет (через apt, иначе ручной tarball в $HOME)
#   2) ставит jq, если его нет
#   3) клонирует и собирает usque, если бинарника ещё нет
#   4) запускает usque register --jwt <jwt>
#   5) печатает private_key и остальные поля из config.json
#
# usque: https://github.com/Diniboy1123/usque

set -euo pipefail

JWT="${1:-}"
WORKDIR="$HOME/.usque-autosetup"
CONFIG_FILE="$WORKDIR/config.json"
USQUE_BIN="$WORKDIR/usque/usque"

if [[ -z "$JWT" ]]; then
  echo "Использование: $0 \"<team_jwt>\"" >&2
  echo "team_jwt берётся с вашей Zero Trust enrollment-страницы" >&2
  echo "(https://<team-name>.cloudflareaccess.com)." >&2
  exit 1
fi

mkdir -p "$WORKDIR"

log() { echo "[*] $*" >&2; }

have() { command -v "$1" >/dev/null 2>&1; }

# ---------- 1. Go ----------
if ! have go; then
  log "Go не найден, пробую установить..."
  if have apt-get; then
    if have sudo; then
      sudo apt-get update -y && sudo apt-get install -y golang-go
    else
      apt-get update -y && apt-get install -y golang-go
    fi
  fi
fi

if ! have go; then
  log "apt не сработал (или недоступен), ставлю Go вручную в \$HOME..."
  GO_TARBALL="go1.23.4.linux-amd64.tar.gz"
  curl -fsSL "https://go.dev/dl/${GO_TARBALL}" -o "$WORKDIR/${GO_TARBALL}"
  rm -rf "$HOME/go-local"
  mkdir -p "$HOME/go-local"
  tar -C "$HOME/go-local" -xzf "$WORKDIR/${GO_TARBALL}"
  export PATH="$HOME/go-local/go/bin:$PATH"
fi

if ! have go; then
  echo "Не удалось установить Go автоматически. Установите вручную: https://go.dev/dl/" >&2
  exit 1
fi
log "Go готов: $(go version)"

# ---------- 2. jq ----------
if ! have jq; then
  log "jq не найден, пробую установить..."
  if have apt-get; then
    if have sudo; then
      sudo apt-get install -y jq
    else
      apt-get install -y jq
    fi
  fi
fi

if ! have jq; then
  echo "Не удалось установить jq автоматически. Установите вручную: apt-get install -y jq" >&2
  exit 1
fi

# ---------- 3. usque ----------
if [[ ! -x "$USQUE_BIN" ]]; then
  log "Собираю usque из исходников..."
  rm -rf "$WORKDIR/usque"
  git clone --depth 1 https://github.com/Diniboy1123/usque "$WORKDIR/usque"
  (
    cd "$WORKDIR/usque"
    CGO_ENABLED=0 go build -ldflags="-s -w" -o usque .
  )
fi

if [[ ! -x "$USQUE_BIN" ]]; then
  echo "Сборка usque не удалась, см. вывод выше." >&2
  exit 1
fi
log "usque готов: $USQUE_BIN"

# ---------- 4. Регистрация ----------
log "Регистрирую устройство..."
"$USQUE_BIN" register --jwt "$JWT" -c "$CONFIG_FILE"

# ---------- 5. Вывод результата ----------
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

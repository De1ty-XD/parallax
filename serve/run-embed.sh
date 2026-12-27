#!/usr/bin/env bash
# ============================================================================
# Local embedding server launcher (llama-server, defaults to 127.0.0.1:11435)
#
#   Usage:
#     MODEL_PATH=/path/to/bge-m3.gguf bash serve/run-embed.sh         # start
#     bash serve/run-embed.sh stop                                    # stop
#     bash serve/run-embed.sh status                                  # status
#     MODEL_PATH=/path/to/bge-m3.gguf bash serve/run-embed.sh restart # restart
#
#   Optional environment variables:
#     LLAMA_BIN=/path/to/llama-server  (or LLAMA_DIR=/path/to/llama.cpp; defaults to PATH)
#     MODEL_PATH=/path/to/embed.gguf   (required for start; alias: MODEL)
#     EMBED_DIR=/path/to/embed-dir     (optional directory fallback if MODEL_PATH unset)
#     HOST=127.0.0.1  PORT=11435  CTX=8192  GPU_LAYERS=999  ALIAS=bge-m3
#     API_KEY=sk-xxx                   (optional; leave empty for localhost-only)
#     FORCE=1                          (force-kill any process holding PORT)
# ============================================================================
set -euo pipefail

resolve_llama_bin() {
  if [ -n "${LLAMA_BIN:-}" ]; then
    echo "$LLAMA_BIN"
    return 0
  fi
  if [ -n "${LLAMA_DIR:-}" ]; then
    for cand in "$LLAMA_DIR/build/bin/llama-server" "$LLAMA_DIR/bin/llama-server" "$LLAMA_DIR/llama-server"; do
      if [ -x "$cand" ]; then
        echo "$cand"
        return 0
      fi
    done
  fi
  command -v llama-server 2>/dev/null || true
}

PORT="${PORT:-11435}"
HOST="${HOST:-127.0.0.1}"
CTX="${CTX:-8192}"
GPU_LAYERS="${GPU_LAYERS:-999}"
API_KEY="${API_KEY:-}"
FORCE="${FORCE:-0}"
ALIAS="${ALIAS:-bge-m3}"
MODEL_PATH="${MODEL_PATH:-${MODEL:-}}"
if [ -z "$MODEL_PATH" ] && [ -n "${EMBED_DIR:-}" ]; then
  MODEL_PATH="$EMBED_DIR/bge-m3-fp16.gguf"
fi

SERVE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIDFILE="$SERVE_DIR/run-embed.pid"
LOGFILE="$SERVE_DIR/run-embed.log"
BASE="http://$HOST:$PORT"
BIN="$(resolve_llama_bin)"

die() { echo "✗ $*" >&2; exit 1; }
info() { echo "  $*"; }

health() { curl -s -m 3 "$BASE/health" 2>/dev/null || true; }

port_busy() { lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; }

pid_running() {
  [ -f "$PIDFILE" ] || return 1
  local p; p="$(cat "$PIDFILE" 2>/dev/null || true)"
  [ -n "$p" ] && kill -0 "$p" 2>/dev/null
}

is_healthy() { [ "$(health)" = '{"status":"ok"}' ]; }

do_stop() {
  if pid_running; then
    local p; p="$(cat "$PIDFILE")"
    info "Stopping pid $p ..."
    kill "$p" 2>/dev/null || true
    for _ in $(seq 1 40); do kill -0 "$p" 2>/dev/null || break; sleep 0.25; done
    if kill -0 "$p" 2>/dev/null; then kill -9 "$p" 2>/dev/null || true; sleep 0.5; fi
    info "Stopped"
  else
    info "No running process recorded in pidfile"
  fi
  rm -f "$PIDFILE"
}

do_status() {
  echo "── embedding server status ────────────────────────────"
  info "Port    : $PORT"
  info "Health  : $(health)"
  info "Log     : $([ -f "$LOGFILE" ] && echo "$LOGFILE" || echo 'not started')"
  if pid_running; then info "PID     : $(cat "$PIDFILE")"; else info "PID     : none"; fi
  if port_busy; then
    info "Listener:"
    lsof -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | tail -n +2 | sed 's/^/            /'
  else
    info "Listener: none"
  fi
  info "Model   : ${MODEL_PATH:-<unset>}"
  echo "───────────────────────────────────────────────────────"
}

do_start() {
  command -v lsof >/dev/null 2>&1 || die "lsof is required for port checks"
  [ -n "$BIN" ] && [ -x "$BIN" ] || die "llama-server not found. Set LLAMA_BIN=/path/to/llama-server (or add llama-server to PATH)."
  [ -n "$MODEL_PATH" ] && [ -f "$MODEL_PATH" ] || die "Embedding model not found: ${MODEL_PATH:-<unset>}. Set MODEL_PATH=/path/to/bge-m3.gguf."

  if is_healthy; then
    echo "✓ embedding server is already running on :$PORT"
    do_status
    return 0
  fi

  if port_busy; then
    if [ "$FORCE" = "1" ]; then
      echo "⚠ FORCE=1: terminating process on :$PORT"
      do_stop
      local victims
      victims="$(lsof -nP -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)"
      [ -n "$victims" ] && kill $victims 2>/dev/null || true
      sleep 1
    else
      {
        echo "✗ Port :$PORT is already in use by another process."
        echo "  Listener:"
        lsof -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | tail -n +2 | sed 's/^/    /'
        echo "  Free the port first, or re-run with FORCE=1 to take it over."
      } >&2
      exit 1
    fi
  fi

  local ARGS=(
    -m "$MODEL_PATH"
    --embeddings
    --embd-normalize 2
    -c "$CTX" -b "$CTX" -ub "$CTX" --parallel 1
    -ngl "$GPU_LAYERS"
    --alias "$ALIAS"
    --metrics
    --timeout 3600
    --no-webui
    --host "$HOST" --port "$PORT"
  )

  if [ -n "$API_KEY" ]; then
    ARGS+=(--api-key "$API_KEY")
  fi

  echo "→ Starting embedding server on :$PORT"
  info "Model: $MODEL_PATH"
  info "Log  : $LOGFILE"
  nohup "$BIN" "${ARGS[@]}" >"$LOGFILE" 2>&1 &
  local pid=$!
  echo "$pid" >"$PIDFILE"

  local i
  for i in $(seq 1 600); do
    if is_healthy; then
      echo "✓ embedding server ready (pid $pid, :$PORT, $(($i / 2))s)"
      do_status
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      rm -f "$PIDFILE"
      echo "✗ Process exited early; tail of log:" >&2
      tail -n 30 "$LOGFILE" >&2
      exit 1
    fi
    sleep 0.5
  done

  echo "✗ Health check timed out (300s); tail of log:" >&2
  tail -n 30 "$LOGFILE" >&2
  exit 1
}

case "${1:-start}" in
  start)   do_start ;;
  stop)    do_stop ;;
  restart) do_stop; do_start ;;
  status)  do_status ;;
  *)       die "Usage: $0 {start|stop|restart|status}" ;;
esac

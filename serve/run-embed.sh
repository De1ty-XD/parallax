#!/usr/bin/env bash
# ============================================================================
# embedding server（llama-server，默认仅监听 127.0.0.1:11435）
#
#   用法:
#     bash serve/run-embed.sh            # 启动（已在运行则直接返回 0）
#     bash serve/run-embed.sh stop       # 停止
#     bash serve/run-embed.sh status     # 查看状态
#     bash serve/run-embed.sh restart
#
#   可选环境变量:
#     PORT=11435 EMBED_DIR=~/models/embed  LLAMA_DIR=~/llama-mtp
#     CTX=8192   API_KEY=sk-xxx            FORCE=1   # 强制清理占用端口的进程
# ============================================================================
set -euo pipefail

LLAMA_DIR="${LLAMA_DIR:-$HOME/llama-mtp}"        # llama.cpp 构建目录
EMBED_DIR="${EMBED_DIR:-$HOME/models/embed}"
PORT="${PORT:-11435}"
HOST="${HOST:-127.0.0.1}"
CTX="${CTX:-8192}"                               # 模型原生上下文上限
API_KEY="${API_KEY:-}"                           # 留空则不鉴权（仅本机监听）
FORCE="${FORCE:-0}"
ALIAS="${ALIAS:-bge-m3}"
MODEL="${MODEL:-$EMBED_DIR/bge-m3-fp16.gguf}"

SERVE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIDFILE="$SERVE_DIR/run-embed.pid"
LOGFILE="$SERVE_DIR/run-embed.log"
BASE="http://$HOST:$PORT"
BIN="$LLAMA_DIR/build/bin/llama-server"

die() { echo "✗ $*" >&2; exit 1; }
info() { echo "  $*"; }

# 状态查询
health() { curl -s -m 3 "$BASE/health" 2>/dev/null || true; }

port_busy() { lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; }

pid_running() {
  [ -f "$PIDFILE" ] || return 1
  local p; p="$(cat "$PIDFILE" 2>/dev/null || true)"
  [ -n "$p" ] && kill -0 "$p" 2>/dev/null
}

is_healthy() { [ "$(health)" = '{"status":"ok"}' ]; }

# 停止
do_stop() {
  if pid_running; then
    local p; p="$(cat "$PIDFILE")"
    info "停止 pid $p ..."
    kill "$p" 2>/dev/null || true
    for _ in $(seq 1 40); do kill -0 "$p" 2>/dev/null || break; sleep 0.25; done
    if kill -0 "$p" 2>/dev/null; then kill -9 "$p" 2>/dev/null || true; sleep 0.5; fi
    info "已停止"
  else
    info "pid 文件无对应进程"
  fi
  rm -f "$PIDFILE"
}

do_status() {
  echo "── embedding server 状态 ──────────────────────────────"
  info "端口    : $PORT"
  info "健康    : $(health)"
  info "启动    : $([ -f "$LOGFILE" ] && echo "$LOGFILE" || echo '未启动过')"
  if pid_running; then info "pid     : $(cat "$PIDFILE")"; else info "pid     : 无"; fi
  if port_busy; then
    info "监听方  :"
    lsof -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | tail -n +2 | sed 's/^/            /'
  else
    info "监听方  : 无"
  fi
  info "模型    : $MODEL"
  echo "───────────────────────────────────────────────────────"
}

# 启动
do_start() {
  command -v lsof >/dev/null 2>&1 || die "缺少 lsof，无法做端口检查"
  [ -x "$BIN" ] || die "找不到 llama-server: $BIN"
  [ -f "$MODEL" ] || die "找不到模型文件: $MODEL（先下载 BGE-M3 GGUF）"

  if is_healthy; then
    echo "✓ embedding server 已在 :$PORT 运行，无需重启"
    do_status
    return 0
  fi

  # 端口已被其他进程占用时默认报错退出，除非 FORCE=1
  if port_busy; then
    if [ "$FORCE" = "1" ]; then
      echo "⚠ FORCE=1：清理占用 :$PORT 的进程"
      do_stop
      local victims
      victims="$(lsof -nP -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)"
      [ -n "$victims" ] && kill $victims 2>/dev/null || true
      sleep 1
    else
      {
        echo "✗ 端口 :$PORT 已被占用，且不是本脚本的 embedding server。"
        echo "  占用方："
        lsof -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | tail -n +2 | sed 's/^/    /'
        echo "  处理办法：先腾空该端口，或显式 FORCE=1 抢占（会杀掉上面的进程）。"
      } >&2
      exit 1
    fi
  fi

  local ARGS=(
    -m "$MODEL"

    # 纯 embedding 模式（pooling 沿用 GGUF 元数据）
    --embeddings
    --embd-normalize 2    # L2 归一化，使点积等价于余弦相似度

    # 上下文与批处理
    -c "$CTX" -b "$CTX" -ub "$CTX" --parallel 1

    # 计算与内存策略
    -ngl 999              # 全部层交给 Metal
    -lm mmap              # 由操作系统管理页缓存

    # 服务接口与超时
    --alias "$ALIAS"      # OpenAI API model 字段名
    --metrics             # Prometheus /metrics
    --timeout 3600
    --no-webui

    --host "$HOST" --port "$PORT"
  )

  if [ -n "$API_KEY" ]; then
    ARGS+=(--api-key "$API_KEY")
  fi

  echo "→ 启动 embedding server :$PORT"
  info "模型 : $MODEL"
  info "日志 : $LOGFILE"
  nohup "$BIN" "${ARGS[@]}" >"$LOGFILE" 2>&1 &
  local pid=$!
  echo "$pid" >"$PIDFILE"

  # 等待健康检查就绪（上限 300s）
  local i
  for i in $(seq 1 600); do
    if is_healthy; then
      echo "✓ embedding server 就绪（pid $pid, :$PORT, $(($i / 2))s）"
      do_status
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      rm -f "$PIDFILE"
      echo "✗ 进程已退出，日志尾部：" >&2
      tail -n 30 "$LOGFILE" >&2
      exit 1
    fi
    sleep 0.5
  done

  echo "✗ 健康检查超时（300s），日志尾部：" >&2
  tail -n 30 "$LOGFILE" >&2
  exit 1
}

case "${1:-start}" in
  start)   do_start ;;
  stop)    do_stop ;;
  restart) do_stop; do_start ;;
  status)  do_status ;;
  *)       die "用法: $0 {start|stop|restart|status}" ;;
esac

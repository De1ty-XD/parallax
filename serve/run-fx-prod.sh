#!/usr/bin/env bash
# ============================================================================
# Local OpenAI-compatible inference server launcher (llama-server)
#
#   Usage:
#     MODEL_PATH=/path/to/model.gguf bash serve/run-fx-prod.sh
#
#   Optional environment variables:
#     LLAMA_BIN=/path/to/llama-server   (or LLAMA_DIR=/path/to/llama.cpp; defaults to PATH)
#     MODEL_PATH=/path/to/model.gguf    (required)
#     MMPROJ_PATH=/path/to/mmproj.gguf  (optional multimodal projector)
#     DRAFT_MODEL_PATH=/path/to/mtp.gguf (optional MTP draft model)
#     DRAFT_N_MAX=2                     (speculative draft token limit)
#     MODEL_ALIAS=qwen38-fx             (OpenAI API model alias; matches FX_ALIAS)
#     HOST=127.0.0.1  PORT=11434
#     CTX_SIZE=65536  PARALLEL=2  GPU_LAYERS=999
#     BATCH_SIZE=4096 UBATCH_SIZE=1024  KV_TYPE=f16
#     API_KEY=sk-xxx                    (optional; leave empty for localhost-only)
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

BIN="$(resolve_llama_bin)"
MODEL_PATH="${MODEL_PATH:-}"
MMPROJ_PATH="${MMPROJ_PATH:-}"
DRAFT_MODEL_PATH="${DRAFT_MODEL_PATH:-}"
DRAFT_N_MAX="${DRAFT_N_MAX:-2}"
MODEL_ALIAS="${MODEL_ALIAS:-${FX_ALIAS:-qwen38-fx}}"
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-11434}"
CTX_SIZE="${CTX_SIZE:-65536}"
PARALLEL="${PARALLEL:-2}"
GPU_LAYERS="${GPU_LAYERS:-999}"
BATCH_SIZE="${BATCH_SIZE:-4096}"
UBATCH_SIZE="${UBATCH_SIZE:-1024}"
KV_TYPE="${KV_TYPE:-f16}"
API_KEY="${API_KEY:-}"

if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
  echo "✗ llama-server binary not found." >&2
  echo "  Install llama.cpp or set LLAMA_BIN=/path/to/llama-server (or LLAMA_DIR=/path/to/llama.cpp)." >&2
  echo "  Alternatively, point Parallax at Ollama or any OpenAI-compatible API via FX_BASE and FX_ALIAS." >&2
  exit 1
fi

if [ -z "$MODEL_PATH" ] || [ ! -f "$MODEL_PATH" ]; then
  echo "✗ MODEL_PATH is not set or does not exist: ${MODEL_PATH:-<empty>}" >&2
  echo "  Example: MODEL_PATH=/path/to/your-model.gguf bash serve/run-fx-prod.sh" >&2
  exit 1
fi

ARGS=(
  -m "$MODEL_PATH"
  -c "$CTX_SIZE" --parallel "$PARALLEL"
  -ngl "$GPU_LAYERS"
  -b "$BATCH_SIZE" -ub "$UBATCH_SIZE"
  -ctk "$KV_TYPE" -ctv "$KV_TYPE"
  --jinja
  --metrics
  --timeout 3600
  --host "$HOST" --port "$PORT" --alias "$MODEL_ALIAS"
)

if [ -n "$MMPROJ_PATH" ]; then
  ARGS+=(--mmproj "$MMPROJ_PATH")
fi

if [ -n "$DRAFT_MODEL_PATH" ]; then
  ARGS+=(-md "$DRAFT_MODEL_PATH" --spec-type draft-mtp --spec-draft-n-max "$DRAFT_N_MAX")
fi

if [ -n "$API_KEY" ]; then
  ARGS+=(--api-key "$API_KEY")
fi

exec "$BIN" "${ARGS[@]}"

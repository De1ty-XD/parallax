#!/usr/bin/env bash
# ============================================================================
# Qwen3.8-Flash-Next-Uncensored (Q6_K) — 生产服务配置
#
#   用法:  ./run-fx-prod.sh
#   可选:  PORT=11434 API_KEY=sk-xxx LLAMA_DIR=~/llama-mtp ./run-fx-prod.sh
# ============================================================================
set -euo pipefail

LLAMA_DIR="${LLAMA_DIR:-$HOME/llama-mtp}"     # 含 MTP 支持的 llama.cpp 构建
MODEL_DIR="${MODEL_DIR:-$HOME/models/qwen38-fx-q6k}"
PORT="${PORT:-11434}"
API_KEY="${API_KEY:-}"                        # 留空则不鉴权（仅限本机监听）

ARGS=(
  # 模型权重与多模态投影
  -m       "$MODEL_DIR/Qwen3.8-Flash-Next-Uncensored-Q6_K-00001-of-00005.gguf"
  --mmproj "$MODEL_DIR/mmproj-Qwen3.8-Flash-Next-Uncensored-F16.gguf"

  # MTP 投机解码（draft-n-max=2；更大值会增加 MoE 验证开销）
  -md "$MODEL_DIR/Qwen3.8-Flash-Next-Uncensored-MTP-draft.gguf"
  --spec-type draft-mtp --spec-draft-n-max 2

  # 上下文总池（按 --parallel 均分；单请求用满 256k 可改为 --parallel 1）
  -c 262144 --parallel 2

  # Metal 全层卸载与批处理参数
  -ngl 999            # 全部层交给 Metal
  -b 4096 -ub 1024    # logical / physical batch 大小

  # KV cache 满精度 f16（内存吃紧可改为 q8_0）
  -ctk f16 -ctv f16

  # 系统页缓存、chat 模板/tool_calls 与监控
  -lm mmap            # 由操作系统管理页缓存
  --jinja             # 启用 Qwen chat 模板与工具调用
  --metrics           # 暴露 Prometheus /metrics
  --timeout 3600

  --host 127.0.0.1 --port "$PORT" --alias qwen38-fx
)

# 启用 API key 鉴权（客户端需携带 Authorization: Bearer <key>）
if [ -n "$API_KEY" ]; then
  ARGS+=(--api-key "$API_KEY")
fi

exec "$LLAMA_DIR/build/bin/llama-server" "${ARGS[@]}"

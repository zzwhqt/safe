#!/bin/zsh
set -eu
cd "$(dirname "$0")"
if [[ ! -x .venv/bin/python ]]; then
  echo "请先按 README 安装本机依赖。"
  exit 1
fi
echo "打开 http://127.0.0.1:18767/ ，保持本窗口运行，按 Control+C 停止。"
exec .venv/bin/python -m backend --ram-read

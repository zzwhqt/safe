#!/bin/zsh
set -eu
url=http://127.0.0.1:18780/
if ! /usr/sbin/lsof -nP -iTCP:18780 -sTCP:LISTEN -t >/dev/null; then
  /usr/bin/ssh -fNT -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -L 127.0.0.1:18780:127.0.0.1:18780 root@218.244.136.138
elif ! /usr/sbin/lsof -nP -a -c ssh -iTCP:18780 -sTCP:LISTEN -t >/dev/null; then
  echo "18780 已被其他应用占用，请先关闭本地测试服务。"
  exit 1
fi
/usr/bin/curl --fail --silent --show-error --location --max-time 8 --output /dev/null "$url"
/usr/bin/open "$url"

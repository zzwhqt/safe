#!/bin/zsh
set -eu
umask 077
cd "$(dirname "$0")/java"
tools="$HOME/Library/Application Support/SafeReview/toolchain"
if [[ -x "$tools/java21/Contents/Home/bin/java" ]]; then
  export JAVA_HOME="$tools/java21/Contents/Home"
else
  export JAVA_HOME="${JAVA_HOME:-$(/usr/libexec/java_home -v 21)}"
fi
export PATH="$JAVA_HOME/bin:$tools/apache-maven-3.9.11/bin:$PATH"
pin="$HOME/Library/Application Support/SafeReview/ram-test/account.sha256"
if [[ ! -f "$pin" ]]; then
  echo "未设置测试账号指纹，已停止。请参阅开发设计。"
  exit 1
fi
mvn -B -ntp package
echo "测试版 http://127.0.0.1:18780/ 。控制用户只在本进程内使用，退出后失效。"
read "choice?是否连接真实测试控制用户？输入 yes 启用，回车只提交申请："
args=()
if [[ "$choice" == yes ]]; then args+=(--safe.prompt=true); fi
exec "$JAVA_HOME/bin/java" -jar target/safe-review-1.0.0.jar --spring.profiles.active=ramtest "${args[@]}"

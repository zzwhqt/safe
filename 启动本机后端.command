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
mvn -B -ntp package
echo "打开 http://127.0.0.1:18779/ ，保持本窗口运行，按 Control+C 停止。"
exec "$JAVA_HOME/bin/java" -jar target/safe-review-1.0.0.jar --safe.ram-read=true

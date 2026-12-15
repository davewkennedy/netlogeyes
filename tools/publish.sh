#!/usr/bin/env bash
# Builds NetLogEyes to run on a machine without .NET installed: one
# self-contained folder per program and platform, under ./dist.
#
#   tools/publish.sh                    # win-x64 and linux-x64
#   tools/publish.sh linux-x64          # just one platform
#   tools/publish.sh win-x64 osx-arm64  # any .NET runtime identifiers
#
# Makes dist/NetLogEyes-<platform>/ (the desktop app) and
# dist/netlogeyes-cli-<platform>/ (the command-line tool). The two get
# folders of their own because their files share names that differ only
# in case (NetLogEyes.dll, netlogeyes.dll), which Windows can't hold side
# by side. Copy a folder anywhere and run NetLogEyes(.exe) or
# netlogeyes(.exe) in it.
#
# Local only: nothing is uploaded anywhere. Runs in Git Bash on Windows
# and in bash on Linux or WSL; needs the .NET 10 SDK.
set -euo pipefail

cd "$(dirname "$0")/.."
rids=("$@")
[ ${#rids[@]} -eq 0 ] && rids=(win-x64 linux-x64)

# Version YYYY.MM.DD.N (see Directory.Build.props): N counts this machine's
# published builds today, 1 for the first. The count lives in
# dist/build-count.txt ("YYYY-MM-DD N"), which is never committed. Every
# platform in one run shares the same number.
mkdir -p dist
today=$(date +%Y-%m-%d)
count=0
if [ -f dist/build-count.txt ]; then
    read -r day n < dist/build-count.txt || true
    [ "${day:-}" = "$today" ] && count=${n:-0}
fi
count=$((count + 1))
echo "$today $count" > dist/build-count.txt
echo "Version $(date +%Y.%m.%d).$count"

publish() { # project folder, output name, runtime id
    local out="dist/$2-$3"
    rm -rf "$out"
    echo "== $out"
    dotnet publish "src/$1" -c Release -r "$3" --self-contained true \
        -p:PublishSingleFile=false -p:DebugType=none -p:GenerateDocumentationFile=false \
        -p:BuildNumber="$count" -o "$out" --nologo -v quiet
}

for rid in "${rids[@]}"; do
    publish NetLogEyes.App NetLogEyes "$rid"
    publish NetLogEyes.Cli netlogeyes-cli "$rid"
done

echo
echo "Done. In ./dist:"
for rid in "${rids[@]}"; do
    for name in NetLogEyes netlogeyes-cli; do
        printf '  %-32s %s\n' "$name-$rid/" "$(du -sh "dist/$name-$rid" | cut -f1)"
    done
done

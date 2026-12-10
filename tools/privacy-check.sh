#!/usr/bin/env bash
# privacy-check.sh - refuse to commit anything that looks like real traffic.
# REQUIREMENTS 13: the repository holds only invented data.
#
# Checks every file git would commit (tracked + staged):
#   1. any *.log must carry the generated-sample marker;
#   2. no file over 5 MB;
#   3. no IPv4 address outside the documentation ranges
#      (192.0.2.x, 198.51.100.x, 203.0.113.x), 127.x and 0.0.0.0.
#      Version numbers such as Chrome/131.0.0.0 are ignored.
# Exit 0 = clean, 1 = something to look at.
#
# Install as a hook:  ln -s ../../tools/privacy-check.sh .git/hooks/pre-commit
set -u
cd "$(git rev-parse --show-toplevel)" || exit 1

marker='#Remark: NetLogEyes generated sample'
fail=0

files=$(git ls-files --cached --others --exclude-standard)

while IFS= read -r f; do
    [ -f "$f" ] || continue
    case "$f" in
        *.log)
            if ! head -n 10 "$f" | grep -qF "$marker"; then
                echo "privacy: $f is a log file without the generated-sample marker"
                fail=1
            fi ;;
    esac
    size=$(wc -c < "$f")
    if [ "$size" -gt 5242880 ]; then
        echo "privacy: $f is $size bytes (over 5 MB)"
        fail=1
    fi
    # Binary files (PNG etc.) are skipped. version="1.0.0.0" isn't an address.
    grep -I -q . "$f" 2>/dev/null || continue
    hits=$(sed -E 's/[Vv]ersion="[0-9.]*"//g' "$f" \
        | grep -o -E '(^|[^0-9./A-Za-z_-])([0-9]{1,3}\.){3}[0-9]{1,3}([^0-9.]|$)' 2>/dev/null \
        | grep -o -E '([0-9]{1,3}\.){3}[0-9]{1,3}' \
        | grep -v -E '^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.|0\.0\.0\.0$)' \
        | sort -u)
    if [ -n "$hits" ]; then
        echo "privacy: $f contains non-test addresses: $(echo $hits)"
        fail=1
    fi
done <<< "$files"

if [ "$fail" -ne 0 ]; then
    echo "privacy: blocked. Replace real data with reserved test addresses."
    exit 1
fi
echo "privacy: clean ($(echo "$files" | wc -l) files checked)"

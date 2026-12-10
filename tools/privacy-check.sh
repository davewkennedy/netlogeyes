#!/usr/bin/env bash
# privacy-check.sh - refuse to commit anything that looks like real traffic.
# REQUIREMENTS 13: the repository holds only invented data.
#
# Checks the content git would commit (the staged copy of each file, plus
# untracked files when run by hand):
#   1. no database files (*.db, *.sqlite, *.db-wal ...), whatever their size;
#   2. any *.log must carry the generated-sample marker;
#   3. no file over 5 MB;
#   4. no IPv4 address outside the documentation ranges (192.0.2.x,
#      198.51.100.x, 203.0.113.x), 127.x and 0.0.0.0. Version numbers
#      such as Chrome/131.0.0.0 and version="1.0.0.0" are ignored;
#   5. no IPv6 address outside the documentation range 2001:db8::/32
#      (and ::1).
# Binary files other than databases (PNG screenshots) can't be scanned:
# make them only from generated data (tools/NetLogEyes.Shots).
# Exit 0 = clean, 1 = something to look at.
#
# Runs as the pre-commit hook (cp tools/privacy-check.sh .git/hooks/pre-commit)
# and in CI (.github/workflows/ci.yml) with --all.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 1

marker='#Remark: NetLogEyes generated sample'
fail=0
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

# Staged and tracked files; untracked ones too unless --staged-only.
files=$(git ls-files --cached; [ "${1:-}" = "--all" ] || git ls-files --others --exclude-standard)

report() { echo "privacy: $1"; fail=1; }

while IFS= read -r f; do
    [ -n "$f" ] || continue
    # Prefer the staged copy (what will actually be committed).
    if git cat-file -e ":$f" 2>/dev/null; then
        git cat-file -p ":$f" > "$tmp"
    elif [ -f "$f" ]; then
        cp "$f" "$tmp"
    else
        continue
    fi

    case "$f" in
        *.db|*.sqlite|*.sqlite3|*.db-wal|*.db-shm|*.db-journal)
            report "$f is a database file; databases never go in the repo"
            continue ;;
        *.log)
            if ! head -n 10 "$tmp" | grep -qF "$marker"; then
                report "$f is a log file without the generated-sample marker"
            fi ;;
    esac
    if head -c 16 "$tmp" | grep -q 'SQLite format 3'; then
        report "$f is an SQLite database"
        continue
    fi

    size=$(wc -c < "$tmp")
    if [ "$size" -gt 5242880 ]; then
        report "$f is $size bytes (over 5 MB)"
    fi

    grep -I -q . "$tmp" 2>/dev/null || continue   # binary: skip text checks

    v4=$(sed -E 's/[Vv]ersion="[0-9.]*"//g' "$tmp" \
        | grep -o -E '(^|[^0-9./A-Za-z_-])([0-9]{1,3}\.){3}[0-9]{1,3}([^0-9.]|$)' \
        | grep -o -E '([0-9]{1,3}\.){3}[0-9]{1,3}' \
        | grep -v -E '^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.|0\.0\.0\.0$)' \
        | sort -u)
    [ -z "$v4" ] || report "$f contains non-test IPv4 addresses: $(echo $v4)"

    # IPv6: hex groups joined by colons, either with "::" or with 5+ groups
    # (so clock times like 23:54:48 don't count).
    v6=$(grep -o -i -E '(^|[^0-9a-z:_.])[0-9a-f]{1,4}(:[0-9a-f]{0,4}){2,7}' "$tmp" \
        | sed -E 's/^[^0-9a-fA-F]//' \
        | grep -i -E '::|^([0-9a-f]{1,4}:){4,}' \
        | grep -c -i -v -E '^(2001:db8:|2001:0db8:|::1$|0*:)' )
    if [ "$v6" -gt 0 ]; then
        list=$(grep -o -i -E '(^|[^0-9a-z:_.])[0-9a-f]{1,4}(:[0-9a-f]{0,4}){2,7}' "$tmp" \
            | sed -E 's/^[^0-9a-fA-F]//' | grep -i -E '::|^([0-9a-f]{1,4}:){4,}' \
            | grep -i -v -E '^(2001:db8:|2001:0db8:|::1$|0*:)' | sort -u | head -5)
        report "$f contains non-test IPv6 addresses: $(echo $list)"
    fi
done <<< "$files"

if [ "$fail" -ne 0 ]; then
    echo "privacy: blocked. Replace real data with reserved test addresses."
    exit 1
fi
echo "privacy: clean ($(echo "$files" | wc -l) files checked)"

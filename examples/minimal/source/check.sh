#!/bin/sh
set -eu

result=$1
count=$(/usr/bin/awk '
  {
    total = 0
    if ($1 !~ /^[0-9]+$/) exit 1
    for (i = 2; i <= NF; i++) {
      if ($i !~ /^-?[0-9]+$/) exit 1
      total += $i * $i
    }
    if (total != $1) exit 1
  }
  END { print NR }
' cases.txt)
test "$count" -gt 0
digest=$(/usr/bin/shasum -a 256 cases.txt | /usr/bin/awk '{print $1}')
mkdir -p "$(dirname "$result")"
printf '{"result":"passed","cases":%s,"sourceSha256":"%s","platform":"%s","architecture":"%s"}\n' \
  "$count" "$digest" "$(/usr/bin/uname -s)" "$(/usr/bin/uname -m)" >"$result"
cat "$result"

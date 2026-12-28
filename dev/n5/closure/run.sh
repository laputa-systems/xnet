#!/bin/sh
# Host driver for the N5 deployed-closure cheap gates (N5-E-BENCH-002,
# measurement only; qualification_claim=false). Runs closure-size.sh and
# idle-memory.sh, which each write their receipt under dev/n5/closure/receipts/.
# The third closure gate (>=95% native WireGuard direct throughput) needs the
# threadripper quiet window and is driven separately by direct-throughput.sh.
# Usage: sh dev/n5/closure/run.sh [all|size|memory]
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
selector=${1:-all}
case "$selector" in
all|size|memory) ;;
*)
    echo "usage: run.sh [all|size|memory]" >&2
    exit 2
    ;;
esac

status=0
if [ "$selector" = all ] || [ "$selector" = size ]; then
    if ! sh "$here/closure-size.sh"; then
        status=1
    fi
fi
if [ "$selector" = all ] || [ "$selector" = memory ]; then
    if ! sh "$here/idle-memory.sh"; then
        status=1
    fi
fi
exit "$status"

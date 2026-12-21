#!/bin/sh
# Read-only Debian preflight. Pass IMAP host, SMTP host and optional SMTP port.
set -eu
imap=${1:-imap.m1.websupport.sk}
smtp=${2:-smtp.m1.websupport.sk}
port=${3:-465}
case "$port" in 465|587) ;; *) echo 'Use 465 or 587'; exit 2;; esac
failed=0
check() {
    if ! "$@"; then failed=1; printf 'FAILED %s\n' "$1"; fi
}
uname -m
check docker --version
check docker compose version
check docker info --format '{{.ServerVersion}}'
check timedatectl show -p NTPSynchronized
if command -v ss >/dev/null; then ss -ltn | awk '$4 ~ /:(80|443|8000)$/' ; fi
tls() {
    host=$1
    service=$2
    shift 2
    printf '%s:%s\n' "$host" "$service"
    check timeout 10 openssl s_client -connect "$host:$service" -servername "$host" -verify_hostname "$host" -verify_return_error -brief "$@" </dev/null
}
tls "$imap" 993
if [ "$port" = 587 ]; then tls "$smtp" 587 -starttls smtp; else tls "$smtp" 465; fi
exit "$failed"

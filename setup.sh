#!/bin/sh
set -eu
umask 077
set -C
if [ -e .env ]; then echo '.env exists, refusing to overwrite' >&2; exit 1; fi
data=$(openssl rand -base64 32 | tr '+/' '-_')
session=$(openssl rand -hex 32)
test "${#data}" = 44
test "${#session}" = 64
sed -e "s/^DATA_KEY=.*/DATA_KEY=$data/" -e "s/^SESSION_KEY=.*/SESSION_KEY=$session/" .env.example > .env

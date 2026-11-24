#!/bin/sh
# atualiza o CENARIO no .env sem mexer no resto
set -e

if [ "$1" != "inseguro" ] && [ "$1" != "protegido" ]; then
    echo "uso: $0 inseguro|protegido" >&2
    exit 2
fi

[ -f .env ] || cp .env.example .env
grep -v '^CENARIO=' .env > .env.tmp || true
echo "CENARIO=$1" >> .env.tmp
mv .env.tmp .env
echo "CENARIO=$1"

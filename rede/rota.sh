#!/bin/sh
# troca a rota padrão pro firewall e depois roda o comando do container
set -e

if [ -n "$GATEWAY" ]; then
    ip route replace default via "$GATEWAY"
    echo "[rota] $(hostname): default via $GATEWAY"
fi

exec "$@"

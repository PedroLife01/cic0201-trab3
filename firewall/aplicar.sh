#!/bin/sh
# uso: aplicar.sh aberto|protegido
ARQ="/firewall/$1.nft"

if [ ! -f "$ARQ" ]; then
    echo "[firewall] $ARQ não encontrado" >&2
    exit 1
fi

nft -f "$ARQ"
echo "[firewall] política $1 carregada"
nft list table inet lab

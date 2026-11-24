#!/bin/sh
set -e

echo "[firewall] ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"

if [ "$CENARIO" = "protegido" ]; then
    POLITICA=protegido
else
    POLITICA=aberto
fi

if [ ! -f "/firewall/$POLITICA.nft" ]; then
    echo "[firewall] AVISO: $POLITICA.nft não existe, usando aberto.nft"
    POLITICA=aberto
fi
sh /firewall/aplicar.sh "$POLITICA"

if [ -f /firewall/extra.sh ]; then
    sh /firewall/extra.sh
fi

exec sleep infinity

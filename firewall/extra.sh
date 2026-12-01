#!/bin/sh
# chamado pelo entrypoint.sh depois de carregar as regras: sobe o ulogd2, que grava
# em /var/log/ulogd/bloqueios.log os pacotes que o protegido.nft manda para o grupo 1
# (no cenário aberto nada é enviado ao grupo, então o arquivo fica vazio)
set -e

PLUGINS=$(dirname "$(find /usr/lib -name ulogd_inppkt_NFLOG.so | head -1)")
mkdir -p /var/log/ulogd
sed "s|@PLUGINS@|$PLUGINS|" /firewall/ulogd.conf > /etc/ulogd.conf
: > /var/log/ulogd/bloqueios.log

# sem o ulogd as regras continuam valendo, só não há registro; não derruba o firewall
if ulogd -d -c /etc/ulogd.conf -p /run/ulogd.pid; then
    echo "[firewall] ulogd2 gravando os bloqueios em /var/log/ulogd/bloqueios.log"
else
    echo "[firewall] AVISO: ulogd2 não subiu, bloqueios não serão registrados (ver /var/log/ulogd/ulogd.log)" >&2
fi

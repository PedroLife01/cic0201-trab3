#!/bin/sh
# carrega as regras do cenário e sobe o ulogd2, que grava em /var/log/ulogd/bloqueios.log
# o que o protegido.nft registra (log ... group 1); no aberto.nft nada é registrado
set -e
[ "$CENARIO" = protegido ] && POLITICA=protegido || POLITICA=aberto
nft -f "/firewall/$POLITICA.nft"
echo "[firewall] política $POLITICA carregada, ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"

# o diretório dos plugins muda com a arquitetura (x86_64, aarch64...)
PLUGINS=$(dirname "$(find /usr/lib -name ulogd_inppkt_NFLOG.so | head -1)")
sed "s|@PLUGINS@|$PLUGINS|" /firewall/ulogd.conf > /etc/ulogd.conf
mkdir -p /var/log/ulogd
: > /var/log/ulogd/bloqueios.log
ulogd -d -c /etc/ulogd.conf -p /run/ulogd.pid || echo "[firewall] AVISO: ulogd2 não subiu, bloqueios não serão registrados" >&2

exec sleep infinity

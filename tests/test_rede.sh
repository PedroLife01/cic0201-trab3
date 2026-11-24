#!/bin/sh
# testes da topologia, das rotas e da captura (precisa do lab no ar)
DC="docker compose"
falhas=0

ok() {
    echo "  [OK]    $1"
}

falha() {
    echo "  [FALHA] $1"
    falhas=$((falhas + 1))
}

checa() {
    desc="$1"
    shift
    if "$@" > /dev/null 2>&1; then
        ok "$desc"
    else
        falha "$desc"
    fi
}

echo "-- containers"
for s in firewall captura cliente-comum cliente-admin web app; do
    checa "$s rodando" sh -c "$DC ps --status running --services | grep -qx $s"
done

echo "-- firewall"
checa "ip_forward=1" sh -c "$DC exec -T firewall cat /proc/sys/net/ipv4/ip_forward | grep -qx 1"
checa "IP nas duas redes" sh -c "$DC exec -T firewall ip -4 addr | grep -q 10.10.1.254 && $DC exec -T firewall ip -4 addr | grep -q 10.10.2.254"

echo "-- rotas"
for c in cliente-comum cliente-admin; do
    checa "$c -> 10.10.2.10 via 10.10.1.254" sh -c "$DC exec -T $c ip route get 10.10.2.10 | grep -q 'via 10.10.1.254'"
done
for s in web app; do
    checa "$s -> 10.10.1.10 via 10.10.2.254" sh -c "$DC exec -T $s ip route get 10.10.1.10 | grep -q 'via 10.10.2.254'"
done
checa "cliente não tem IP na rede dos servidores" sh -c "! $DC exec -T cliente-comum ip -4 addr | grep -q 10.10.2."

# tenta ir pro servidor usando o host (10.10.1.1) como roteador, tem que falhar
desvio=$($DC exec -T cliente-comum sh -c '
    ip route add 10.10.2.10/32 via 10.10.1.1 2>/dev/null
    curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://web.lab/
    ip route del 10.10.2.10/32 2>/dev/null' 2>/dev/null)
if [ "$desvio" = "000" ]; then
    ok "não dá pra contornar o firewall pelo host"
else
    falha "desvio pelo host funcionou (HTTP $desvio)"
fi

echo "-- web"
codigo=$($DC exec -T cliente-comum curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://web.lab/ 2>/dev/null)
case "$codigo" in
    200|301|302|308) ok "http://web.lab/ -> $codigo" ;;
    *) falha "http://web.lab/ -> '$codigo'" ;;
esac

echo "-- captura"
DONO="-e HOST_UID=$(id -u) -e HOST_GID=$(id -g)"
$DC exec -T $DONO captura sh /captura/capturar.sh iniciar teste-rede clientes tcp port 80 > /dev/null
$DC exec -T cliente-comum curl -s -o /dev/null --max-time 5 http://web.lab/ > /dev/null 2>&1
$DC exec -T $DONO captura sh /captura/capturar.sh parar > /dev/null
n=$($DC exec -T captura sh -c 'tcpdump -r /evidencias/teste-rede.pcap -nn 2>/dev/null | wc -l')
if [ "${n:-0}" -gt 0 ]; then
    ok "captura gravou $n pacotes"
else
    falha "captura não gravou nada"
fi
rm -f evidencias/teste-rede.pcap

echo "-- $falhas falha(s)"
[ "$falhas" -eq 0 ]

#!/bin/sh
# testes da topologia, das rotas e da captura (precisa do lab no ar)
. scripts/comum.sh

echo "-- containers"
for s in firewall captura cliente-comum cliente-admin web app; do
    checa "$s rodando" sh -c "$DC ps --status running --services | grep -qx $s"
done

echo "-- firewall"
checa "ip_forward=1" sh -c "$DC exec -T firewall cat /proc/sys/net/ipv4/ip_forward | grep -qx 1"
checa "IP nas duas redes" sh -c "$DC exec -T firewall ip -4 addr | grep 10.10.1.254 && $DC exec -T firewall ip -4 addr | grep 10.10.2.254"

echo "-- rotas"
rota() { checa "$1 -> $2 via $3" sh -c "$DC exec -T $1 ip route get $2 | grep -q 'via $3'"; }
rota cliente-comum 10.10.2.10 10.10.1.254
rota cliente-admin 10.10.2.10 10.10.1.254
rota web 10.10.1.10 10.10.2.254
rota app 10.10.1.10 10.10.2.254
checa "cliente não tem IP na rede dos servidores" sh -c "! $DC exec -T cliente-comum ip -4 addr | grep -q 10.10.2."
# tenta ir pro servidor usando o host (10.10.1.1) como roteador, tem que falhar
igual "não dá pra contornar o firewall pelo host" "$(cli 'ip route add 10.10.2.10/32 via 10.10.1.1
    curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://web.lab/; ip route del 10.10.2.10/32')" 000

echo "-- web"
c=$(cli "curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://web.lab/")
case "$c" in 200|301) ok "http://web.lab/ -> $c" ;; *) falha "http://web.lab/ -> '$c'" ;; esac

echo "-- captura"
$DC exec -T captura sh /captura/capturar.sh iniciar teste-rede clientes tcp port 80 > /dev/null
cli "curl -s -o /dev/null http://web.lab/"
$DC exec -T captura sh /captura/capturar.sh parar > /dev/null
n=$($DC exec -T captura sh -c 'tcpdump -r /evidencias/teste-rede.pcap -nn 2>/dev/null | wc -l')
[ "${n:-0}" -gt 0 ] && ok "captura gravou $n pacotes" || falha "captura não gravou nada"
checa "pcap fica com o dono da pasta evidencias/" test -O evidencias/teste-rede.pcap
rm -f evidencias/teste-rede.pcap
fim

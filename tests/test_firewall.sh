#!/bin/sh
# testes do firewall (Módulo 4): conexões permitidas e bloqueadas e registro dos bloqueios
# precisa do lab no ar; confere o cenário atual
. scripts/comum.sh
LOG=/var/log/ulogd/bloqueios.log
echo "-- cenário: $cenario"
conecta() { igual "$1 -> $2:$3" "$(conexao "$1" "$2" "$3")" "$4"; }
# servidor abrindo conexão para um cliente (nc escutando na 9000 do cliente-comum)
web_para_cliente() { $DC exec -d cliente-comum timeout 6 nc -l 9000; sleep 1; conecta web 10.10.1.10 9000 "$1"; }
# quantas linhas do log de bloqueios têm todos os trechos dados
no_log() { $DC exec -T firewall cat $LOG | grep -F "$1" | grep -F "$2" | grep -cF "$3"; }
regras=$($DC exec -T firewall nft list chain inet lab forward)

if [ "$cenario" = inseguro ]; then
    case "$regras" in *"policy accept"*) ok "forward com policy accept" ;; *) falha "forward sem policy accept" ;; esac
    conecta cliente-comum web.lab 80 PERMITIDO
    conecta cliente-comum web.lab 8080 PERMITIDO
    conecta cliente-comum app 8000 PERMITIDO
    web_para_cliente PERMITIDO
    fim
fi

echo "-- regras"
case "$regras" in *"policy drop"*) ok "forward com policy drop" ;; *) falha "forward sem policy drop" ;; esac
case "$regras" in *"log prefix"*"group 1"*) ok "regras de log (NFLOG grupo 1)" ;; *) falha "sem regra de log" ;; esac
checa "ulogd2 rodando no firewall" $DC exec -T firewall sh -c 'kill -0 "$(cat /run/ulogd.pid)"'

echo "-- conexões permitidas"
conecta cliente-comum web.lab 80 PERMITIDO
conecta cliente-comum web.lab 443 PERMITIDO
conecta cliente-admin web.lab 443 PERMITIDO
conecta cliente-admin web.lab 8080 PERMITIDO
igual "web -> app:8000 (proxy do Nginx)" "$(cli "$CURL -o /dev/null -w '%{http_code}' https://web.lab/saude")" 200

echo "-- conexões bloqueadas"
antes_8080=$(no_log "SRC=10.10.1.10" "DST=10.10.2.10" "DPT=8080 ")
antes_8000=$(no_log "SRC=10.10.1.20" "DST=10.10.2.20" "DPT=8000 ")
antes_srv=$(no_log "servidor->cliente" "SRC=10.10.2.10" "DPT=9000 ")
conecta cliente-comum web.lab 8080 BLOQUEADO
conecta cliente-comum app 8000 BLOQUEADO
conecta cliente-admin app 8000 BLOQUEADO
conecta cliente-comum web.lab 22 BLOQUEADO
checa "ping cliente -> web bloqueado" sh -c "! $DC exec -T cliente-comum ping -c 1 -W 2 web.lab"
web_para_cliente BLOQUEADO

echo "-- registros dos bloqueios ($LOG)"
sleep 1
[ "$(no_log "SRC=10.10.1.10" "DST=10.10.2.10" "DPT=8080 ")" -gt "$antes_8080" ] && ok "cliente-comum -> web:8080 registrado" || falha "cliente-comum -> web:8080 não apareceu no log"
[ "$(no_log "SRC=10.10.1.20" "DST=10.10.2.20" "DPT=8000 ")" -gt "$antes_8000" ] && ok "cliente-admin -> app:8000 registrado" || falha "cliente-admin -> app:8000 não apareceu no log"
[ "$(no_log "servidor->cliente" "SRC=10.10.2.10" "DPT=9000 ")" -gt "$antes_srv" ] && ok "web -> cliente:9000 registrado" || falha "web -> cliente:9000 não apareceu no log"
igual "conexões permitidas (80/443) fora do log" "$($DC exec -T firewall cat $LOG | grep -F SRC=10.10.1.10 | grep -cE 'DPT=(80|443) ')" 0
fim

#!/bin/sh
# testes do firewall (Módulo 4): conexões permitidas e bloqueadas e registro dos bloqueios
# precisa do lab no ar; confere o cenário que estiver rodando (inseguro ou protegido)
DC="docker compose"
LOG=/var/log/ulogd/bloqueios.log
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

# conexão TCP de um container para destino:porta; esperado PERMITIDO ou BLOQUEADO
conexao() {
    origem="$1"; destino="$2"; porta="$3"; esperado="$4"
    if $DC exec -T "$origem" nc -z -w 3 "$destino" "$porta" > /dev/null 2>&1; then
        r=PERMITIDO
    else
        r=BLOQUEADO
    fi
    if [ "$r" = "$esperado" ]; then
        ok "$origem -> $destino:$porta $r"
    else
        falha "$origem -> $destino:$porta $r (esperado $esperado)"
    fi
}

# o web não tem nc; abre a conexão com o /dev/tcp do bash
web_para_cliente() {
    esperado="$1"
    $DC exec -d cliente-comum sh -c 'timeout 6 nc -l 9000 > /dev/null' 2> /dev/null
    sleep 1
    r=$($DC exec -T web bash -c 'timeout 3 bash -c "echo > /dev/tcp/10.10.1.10/9000" 2>/dev/null && echo PERMITIDO || echo BLOQUEADO' 2> /dev/null | tr -d '\r')
    if [ "$r" = "$esperado" ]; then
        ok "web -> cliente-comum:9000 (conexão iniciada pelo servidor) $r"
    else
        falha "web -> cliente-comum:9000 $r (esperado $esperado)"
    fi
}

# linhas do log de bloqueios que contêm todos os trechos dados
no_log() {
    $DC exec -T firewall cat "$LOG" 2> /dev/null | grep -F "$1" | grep -F "$2" | grep -cF "$3"
}

cenario=$($DC exec -T firewall printenv CENARIO 2>/dev/null)
[ "$cenario" = "protegido" ] || cenario=inseguro
echo "-- cenário: $cenario"

regras=$($DC exec -T firewall nft list chain inet lab forward 2> /dev/null)

if [ "$cenario" = "inseguro" ]; then
    case "$regras" in *"policy accept"*) ok "forward com policy accept" ;; *) falha "forward sem policy accept" ;; esac
    echo "-- conexões (tudo passa)"
    conexao cliente-comum web.lab 80 PERMITIDO
    conexao cliente-comum web.lab 8080 PERMITIDO
    conexao cliente-comum app 8000 PERMITIDO
    web_para_cliente PERMITIDO
    echo "-- $falhas falha(s)"
    [ "$falhas" -eq 0 ]
    exit
fi

echo "-- regras"
case "$regras" in *"policy drop"*) ok "forward com policy drop" ;; *) falha "forward sem policy drop" ;; esac
case "$regras" in *"log prefix"*"group 1"*) ok "regras de log (NFLOG grupo 1)" ;; *) falha "sem regra de log" ;; esac
checa "ulogd2 rodando no firewall" $DC exec -T firewall sh -c 'kill -0 "$(cat /run/ulogd.pid)"'

echo "-- conexões permitidas"
conexao cliente-comum web.lab 80 PERMITIDO
conexao cliente-comum web.lab 443 PERMITIDO
conexao cliente-admin web.lab 443 PERMITIDO
conexao cliente-admin web.lab 8080 PERMITIDO
c=$($DC exec -T cliente-comum curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert /certs/ca.crt https://web.lab/saude 2> /dev/null)
[ "$c" = "200" ] && ok "web -> app:8000 (proxy do Nginx) funciona" || falha "web -> app:8000: https://web.lab/saude -> '$c'"

echo "-- conexões bloqueadas"
antes_8080=$(no_log "SRC=10.10.1.10" "DST=10.10.2.10" "DPT=8080 ")
antes_8000=$(no_log "SRC=10.10.1.20" "DST=10.10.2.20" "DPT=8000 ")
antes_srv=$(no_log "servidor->cliente" "SRC=10.10.2.10" "DPT=9000 ")
conexao cliente-comum web.lab 8080 BLOQUEADO
conexao cliente-comum app 8000 BLOQUEADO
conexao cliente-admin app 8000 BLOQUEADO
conexao cliente-comum web.lab 22 BLOQUEADO
checa "ping cliente -> web bloqueado" sh -c "! $DC exec -T cliente-comum ping -c 1 -W 2 web.lab"
web_para_cliente BLOQUEADO

echo "-- registros dos bloqueios ($LOG)"
sleep 1
depois=$(no_log "SRC=10.10.1.10" "DST=10.10.2.10" "DPT=8080 ")
[ "$depois" -gt "$antes_8080" ] && ok "cliente-comum -> web:8080 registrado" || falha "cliente-comum -> web:8080 não apareceu no log"
depois=$(no_log "SRC=10.10.1.20" "DST=10.10.2.20" "DPT=8000 ")
[ "$depois" -gt "$antes_8000" ] && ok "cliente-admin -> app:8000 registrado" || falha "cliente-admin -> app:8000 não apareceu no log"
depois=$(no_log "servidor->cliente" "SRC=10.10.2.10" "DPT=9000 ")
[ "$depois" -gt "$antes_srv" ] && ok "web -> cliente:9000 registrado" || falha "web -> cliente:9000 não apareceu no log"
n=$($DC exec -T firewall cat "$LOG" 2> /dev/null | grep -F "SRC=10.10.1.10" | grep -cE "DPT=(80|443) ")
[ "$n" -eq 0 ] && ok "conexões permitidas (80/443) não aparecem no log" || falha "$n conexões permitidas no log"

echo "-- $falhas falha(s)"
[ "$falhas" -eq 0 ]

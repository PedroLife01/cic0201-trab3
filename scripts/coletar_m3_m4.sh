#!/bin/sh
# coleta os registros de teste do M3 (autenticação) e do M4 (firewall) no cenário em execução
# uso: sh scripts/coletar_m3_m4.sh   (gera evidencias/m3-autenticacao-<cenário>.txt e m4-*-<cenário>.*)
DC="docker compose"
CA=/certs/ca.crt

cenario=$($DC exec -T web printenv CENARIO 2>/dev/null)
[ "$cenario" = "protegido" ] || cenario=inseguro
if [ "$cenario" = "protegido" ]; then
    URL=https://web.lab
else
    URL=http://web.lab
fi

# executa um comando num container, mostra o comando e a saída
roda() {
    c="$1"; shift
    printf "$ [%s] %s\n" "$c" "$*"
    $DC exec -T "$c" sh -c "$*" 2>&1 | sed 's/^/    /'
}

# tenta conectar e escreve PERMITIDO/BLOQUEADO
conecta() {
    desc="$1"; origem="$2"; destino="$3"; porta="$4"; esperado="$5"
    if $DC exec -T "$origem" nc -z -w 3 "$destino" "$porta" > /dev/null 2>&1; then
        r=PERMITIDO
    else
        r=BLOQUEADO
    fi
    [ "$r" = "$esperado" ] && ok=OK || ok="DIFERENTE DO ESPERADO"
    printf '%-45s %-14s -> %-12s %-5s %-10s esperado %-10s [%s]\n' \
        "$desc" "$origem" "$destino" "$porta" "$r" "$esperado" "$ok"
}

# ---------------------------------------------------------------- M3
arq=evidencias/m3-autenticacao-$cenario.txt
{
    echo "M3 - autenticação, cenário $cenario ($(date -Iseconds))"
    echo
    echo "== 1) login com senha certa"
    roda cliente-comum "rm -f /tmp/c; curl -s -o /dev/null -D - --cacert $CA -c /tmp/c -d 'usuario=alice&senha=SenhaSecreta123' $URL/login | grep -iE '^(HTTP|Location|Set-Cookie)'"
    echo "== 2) área protegida com o cookie da sessão"
    roda cliente-comum "curl -s -w '\n[HTTP %{http_code}]\n' --cacert $CA -b /tmp/c $URL/area-protegida"
    echo "== 3) login com senha errada"
    roda cliente-comum "curl -s -w '\n[HTTP %{http_code}]\n' --cacert $CA -d 'usuario=alice&senha=errada' $URL/login"
    echo "== 4) login com usuário inexistente"
    roda cliente-comum "curl -s -w '\n[HTTP %{http_code}]\n' --cacert $CA -d 'usuario=mallory&senha=SenhaSecreta123' $URL/login"
    echo "== 5) área protegida sem cookie"
    roda cliente-comum "curl -s -w '\n[HTTP %{http_code}]\n' --cacert $CA $URL/area-protegida"
    echo "== 6) área protegida com cookie forjado"
    roda cliente-comum "curl -s -w '\n[HTTP %{http_code}]\n' --cacert $CA -H 'Cookie: sessao=00000000000000000000000000000000' $URL/area-protegida"
    echo "== 7) log do Nginx dessas requisições"
    $DC logs --no-log-prefix web 2>&1 | grep -E '/login|/area-protegida' | tail -6 | sed 's/^/    /'
    echo
    echo "== 8) integridade com HMAC, antes e depois de alterar a mensagem"
    sh scripts/m3_autenticacao.sh hmac | tail -n +2
} > "$arq" 2>&1
echo "[coleta] $arq"

# ---------------------------------------------------------------- M4
arq=evidencias/m4-conexoes-$cenario.txt
{
    echo "M4 - conexões permitidas e bloqueadas, cenário $cenario ($(date -Iseconds))"
    echo
    echo "== regras carregadas"
    $DC exec -T firewall nft list table inet lab | sed 's/^/    /'
    echo
    echo "== contadores antes"
    $DC exec -T firewall nft list counters table inet lab 2>&1 | grep -E 'counter|packets' | sed 's/^/    /'
    echo
    echo "== testes (nc -z, 3 s de espera)"
    conecta "HTTP do cliente comum"              cliente-comum web.lab 80   PERMITIDO
    if [ "$cenario" = "protegido" ]; then
        conecta "HTTPS do cliente comum"         cliente-comum web.lab 443  PERMITIDO
        conecta "HTTPS do admin"                 cliente-admin web.lab 443  PERMITIDO
    else
        conecta "HTTPS (Nginx sem 443 no inseguro)" cliente-comum web.lab 443 BLOQUEADO
    fi
    conecta "administração pelo admin"           cliente-admin web.lab 8080 PERMITIDO
    if [ "$cenario" = "protegido" ]; then
        conecta "administração pelo cliente comum"   cliente-comum web.lab 8080 BLOQUEADO
        conecta "app direto (sem passar pelo Nginx)" cliente-comum app     8000 BLOQUEADO
        conecta "app direto pelo admin"              cliente-admin app     8000 BLOQUEADO
        conecta "SSH no servidor web"                cliente-comum web.lab 22   BLOQUEADO
    else
        conecta "administração pelo cliente comum"   cliente-comum web.lab 8080 PERMITIDO
        conecta "app direto (sem passar pelo Nginx)" cliente-comum app     8000 PERMITIDO
        conecta "app direto pelo admin"              cliente-admin app     8000 PERMITIDO
        conecta "SSH no servidor web (nada escutando)" cliente-comum web.lab 22 BLOQUEADO
    fi
    echo
    echo "== servidor abrindo conexão para um cliente (nc escutando na 9000 do cliente-comum)"
    $DC exec -d cliente-comum sh -c 'timeout 8 nc -l 9000 > /dev/null' 2>/dev/null
    sleep 1
    if $DC exec -T web sh -c 'command -v nc' > /dev/null 2>&1; then
        conecta "web -> cliente" web 10.10.1.10 9000 "$([ "$cenario" = protegido ] && echo BLOQUEADO || echo PERMITIDO)"
    else
        r=$($DC exec -T web sh -c 'timeout 3 bash -c "echo > /dev/tcp/10.10.1.10/9000" 2>/dev/null && echo PERMITIDO || echo BLOQUEADO')
        echo "web -> cliente-comum:9000: $r (esperado $([ "$cenario" = protegido ] && echo BLOQUEADO || echo PERMITIDO))"
    fi
    echo
    echo "== ping do cliente comum para o web"
    roda cliente-comum "ping -c 2 -W 1 web.lab | tail -2"
    echo
    echo "== contadores depois"
    $DC exec -T firewall nft list counters table inet lab 2>&1 | grep -E 'counter|packets' | sed 's/^/    /'
    $DC exec -T firewall nft list chain inet lab forward 2>&1 | grep -E 'counter' | sed 's/^/    /'
    echo
    echo "== registros de bloqueio (ulogd2, /var/log/ulogd/bloqueios.log no firewall)"
    $DC exec -T firewall tail -n 20 /var/log/ulogd/bloqueios.log 2>&1 | sed 's/^/    /'
} > "$arq" 2>&1
echo "[coleta] $arq"

# captura dos dois lados do firewall durante tentativas de acesso não autorizado
NOME="m4-bloqueio-$cenario"
DONO="-e HOST_UID=$(id -u) -e HOST_GID=$(id -g)"
$DC exec -T $DONO captura sh -c '
    ic=$(ip -o -4 addr show | awk "\$4 ~ /^10\.10\.1\./ {print \$2; exit}")
    is=$(ip -o -4 addr show | awk "\$4 ~ /^10\.10\.2\./ {print \$2; exit}")
    filtro="tcp port 8080 or tcp port 8000 or tcp port 22"
    timeout -s INT 10 tcpdump -i $ic -nn -U --immediate-mode -Z root -w /evidencias/'"$NOME"'-clientes.pcap $filtro 2>/dev/null &
    timeout -s INT 10 tcpdump -i $is -nn -U --immediate-mode -Z root -w /evidencias/'"$NOME"'-servidores.pcap $filtro 2>/dev/null &
    wait
    [ -n "$HOST_UID" ] && chown "$HOST_UID:${HOST_GID:-$HOST_UID}" /evidencias/'"$NOME"'-*.pcap
' &
sleep 2
$DC exec -T cliente-comum sh -c 'nc -z -w 2 web.lab 8080; nc -z -w 2 app 8000; nc -z -w 2 web.lab 22' > /dev/null 2>&1
wait
arq=evidencias/$NOME-analise.txt
{
    echo "M4 - tentativas do cliente-comum para web:8080, app:8000 e web:22, cenário $cenario"
    echo "lado dos clientes (o que saiu do cliente):"
    $DC exec -T captura tcpdump -r "/evidencias/$NOME-clientes.pcap" -nn 2>/dev/null | sed 's/^/    /'
    echo "lado dos servidores (o que o firewall deixou passar):"
    $DC exec -T captura tcpdump -r "/evidencias/$NOME-servidores.pcap" -nn 2>/dev/null | sed 's/^/    /'
} > "$arq"
echo "[coleta] $arq e evidencias/$NOME-{clientes,servidores}.pcap"

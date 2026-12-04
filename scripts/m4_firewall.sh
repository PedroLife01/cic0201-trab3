#!/bin/sh
# Módulo 4: conexões permitidas e bloqueadas, contadores, registros de bloqueio e captura
# dos dois lados do firewall. O terminal mostra só o resumo; vão para evidencias/:
#   m4-conexoes-<cenário>.txt          este resumo + regras carregadas e registros de bloqueio
#   m4-bloqueio-<cenário>-*.pcap       captura dos dois lados (Wireshark)
#   m4-bloqueio-<cenário>-analise.txt  os pacotes das duas capturas (tcpdump)
. scripts/comum.sh
exige_lab
ARQ="evidencias/m4-conexoes-$cenario.txt"
NOME=m4-bloqueio-$cenario

# descrição, origem, destino, porta, esperado no inseguro, esperado no protegido
testa() {
    [ "$cenario" = protegido ] && esperado=$6 || esperado=$5
    r=$(conexao "$2" "$3" "$4")
    linha=$(printf '%-13s -> %-15s %-9s  %s' "$2" "$3:$4" "$r" "$1")
    [ "$r" = "$esperado" ] && deu_ok "$linha" || falhou "$linha (esperado $esperado)"
}

status_arq=$(mktemp)
trap 'rm -f "$status_arq"' EXIT INT TERM
{
trap limpa_captura EXIT INT TERM
echo "M4 - firewall, cenário $cenario ($(date -Iseconds))"

passo "regras carregadas no firewall"
info "$($DC exec -T firewall nft list chain inet lab forward | sed -n 's/.*hook forward.*policy \([a-z]*\).*/política padrão do forward: \1/p') (regras completas em $ARQ)"

passo "testes de conexão TCP (3 s de espera)"
testa "HTTP"                           cliente-comum web.lab 80   PERMITIDO PERMITIDO
testa "HTTPS"                          cliente-comum web.lab 443  BLOQUEADO PERMITIDO
testa "HTTPS do admin"                 cliente-admin web.lab 443  BLOQUEADO PERMITIDO
testa "administração pelo admin"       cliente-admin web.lab 8080 PERMITIDO PERMITIDO
testa "administração pelo comum"       cliente-comum web.lab 8080 PERMITIDO BLOQUEADO
testa "app direto, sem o Nginx"        cliente-comum app     8000 PERMITIDO BLOQUEADO
testa "app direto pelo admin"          cliente-admin app     8000 PERMITIDO BLOQUEADO
testa "SSH (nada escutando)"           cliente-comum web.lab 22   BLOQUEADO BLOQUEADO
$DC exec -d cliente-comum timeout 8 nc -l 9000
sleep 1
testa "servidor abrindo conexão"       web           10.10.1.10 9000 PERMITIDO BLOQUEADO
[ "$cenario" = protegido ] && esperado=BLOQUEADO || esperado=PERMITIDO
r=$(cli "ping -c 2 -W 1 web.lab > /dev/null && echo PERMITIDO || echo BLOQUEADO")
linha=$(printf '%-13s -> %-15s %-9s  %s' cliente-comum web.lab "$r" "ping (ICMP)")
[ "$r" = "$esperado" ] && deu_ok "$linha" || falhou "$linha (esperado $esperado)"

passo "contadores do firewall depois dos testes"
# contador anônimo numa regra (nome = comment ou prefixo do log) ou contador nomeado
$DC exec -T firewall nft list table inet lab | awk '
    function mostra(n, nome) { printf "            %6s pacotes  %s\n", n, nome }
    /^[ \t]*counter [a-z_]+ \{/ { nomeado = $2; next }
    /^[ \t]*packets [0-9]+/ { mostra($2, nomeado); next }
    /counter packets [0-9]+/ {
        n = $0; sub(/.*counter packets /, "", n); sub(/ .*/, "", n)
        nome = $0
        if (nome ~ /comment "/) { sub(/.*comment "/, "", nome); sub(/".*/, "", nome) }
        else if (nome ~ /prefix "/) { sub(/.*prefix "(lab )?/, "", nome); sub(/:?".*/, "", nome) }
        else nome = "(regra sem nome)"
        mostra(n, nome) }'

passo "registros de bloqueio (ulogd2)"
n=$($DC exec -T firewall sh -c 'wc -l < /var/log/ulogd/bloqueios.log' | tr -d '\r ')
if [ "$cenario" = protegido ]; then
    [ "${n:-0}" -gt 0 ] && deu_ok "$n bloqueio(s) registrados em /var/log/ulogd/bloqueios.log (make bloqueios)" \
                        || falhou "nenhum bloqueio registrado em /var/log/ulogd/bloqueios.log"
else
    info "o cenário inseguro não registra bloqueios ($n linhas no log)"
fi

# captura dos dois lados do firewall durante tentativas de acesso não autorizado:
# o pacote aparece saindo do cliente, mas no protegido não chega à rede dos servidores
passo "captura dos dois lados do firewall: cliente-comum tenta web:8080, app:8000 e web:22"
FILTRO="tcp port 8080 or tcp port 8000 or tcp port 22"
inicia_captura $NOME-clientes clientes $FILTRO
inicia_captura $NOME-servidores servidores $FILTRO
for alvo in "web.lab 8080" "app 8000" "web.lab 22"; do conexao cliente-comum $alvo > /dev/null; done
para_captura
pacotes() { $DC exec -T captura sh -c "tcpdump -r /evidencias/$NOME-$1.pcap -nn 2>/dev/null | wc -l" | tr -d '\r '; }
if [ "$cenario" = protegido ]; then
    resultado "pacotes que chegaram na rede dos servidores" "$(pacotes servidores)" 0
else
    s=$(pacotes servidores)
    [ "${s:-0}" -gt 0 ] && deu_ok "pacotes que chegaram na rede dos servidores: $s (nada bloqueado)" \
                        || falhou "nenhum pacote chegou na rede dos servidores (esperado passar tudo)"
fi
{
echo "M4 - tentativas do cliente-comum para web:8080, app:8000 e web:22, cenário $cenario"
for lado in clientes servidores; do
    echo "lado dos $lado:"
    $DC exec -T captura tcpdump -r /evidencias/$NOME-$lado.pcap -nn 2>/dev/null | sed 's/^/    /'
done
} > evidencias/$NOME-analise.txt
info "pacotes das duas capturas em evidencias/$NOME-analise.txt"

if resumo M4; then echo 0 > "$status_arq"; else echo 1 > "$status_arq"; fi
} 2>&1 | tee "$ARQ"

# só no arquivo: regras completas e registros de bloqueio
{
echo
echo "regras carregadas (nft list table inet lab):"
$DC exec -T firewall nft list table inet lab | sed 's/^/    /'
echo
echo "registros de bloqueio (tail -n 20 /var/log/ulogd/bloqueios.log):"
$DC exec -T firewall tail -n 20 /var/log/ulogd/bloqueios.log | sed 's/^/    /'
} >> "$ARQ"

rc=$(cat "$status_arq" 2>/dev/null)
exit "${rc:-1}"

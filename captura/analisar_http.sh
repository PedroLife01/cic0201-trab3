#!/bin/sh
# mostra o que dá pra ler de um pcap com tráfego HTTP
# uso: analisar_http.sh arquivo.pcap
arq="$1"

titulo() {
    echo "-----------------------------------------------------------"
    echo "$1"
    echo "-----------------------------------------------------------"
}

titulo "1) Conversas TCP"
tshark -r "$arq" -q -z conv,tcp 2>/dev/null | grep '<->'

titulo "2) Requisições HTTP"
tshark -r "$arq" -Y http.request -T fields -E header=y -E separator='|' \
    -e frame.number -e ip.src -e http.request.method -e http.request.uri \
    -e http.host -e http.user_agent -e http.cookie 2>/dev/null

titulo "3) Formulário enviado"
tshark -r "$arq" -Y urlencoded-form -V -O urlencoded-form 2>/dev/null | grep 'Form item' | sed 's/^ *//'

titulo "4) Respostas HTTP"
tshark -r "$arq" -Y http.response -T fields -E header=y -E separator='|' \
    -e frame.number -e http.response.code -e http.server -e http.set_cookie 2>/dev/null

titulo "5) Pacote do login (tcpdump -A)"
tcpdump -r "$arq" -nn -A 2>/dev/null | grep -B8 'senha=' | head -30

titulo "6) Follow TCP Stream da primeira conexão"
tshark -r "$arq" -q -z follow,tcp,ascii,0 2>/dev/null | head -60

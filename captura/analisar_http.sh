#!/bin/sh
# mostra o que dá pra ler de um pcap com tráfego HTTP
# uso: analisar_http.sh [-c] arquivo.pcap
#   sem -c: resumo curto, para o terminal (o conteúdo em si se vê no Wireshark)
#   com -c: relatório completo, com o tráfego (as demonstrações gravam em evidencias/*-analise.txt)
[ "$1" = -c ] && { completo=1; shift; }
arq="$1"
if [ -z "$arq" ] || [ ! -r "$arq" ]; then
    echo "arquivo não encontrado: ${arq:-<vazio>} (use NOME=<arquivo_sem_pcap>)" >&2
    exit 1
fi
ts() { tshark -r "$arq" "$@"; }

if [ -z "$completo" ]; then
    pacotes=$(tcpdump -r "$arq" -nn 2>/dev/null | wc -l)
    conexoes=$(ts -q -z conv,tcp 2>/dev/null | grep -c '<->')
    echo "$pacotes pacotes, $conexoes conexão(ões) TCP"
    # cada requisição com o código da resposta (casadas pelo frame da requisição)
    reqs=$(ts -Y http -T fields -e frame.number -e http.request.method -e http.request.uri \
              -e http.request_in -e http.response.code 2>/dev/null | awk -F'\t' '
        $2 != "" { n++; f[n] = $1; r[$1] = $2 " " $3 }
        $5 != "" { c[$4] = $5 }
        END { for (i = 1; i <= n; i++)
                  printf "%s%s -> %s", (i > 1 ? ", " : ""), r[f[i]], (f[i] in c ? c[f[i]] : "sem resposta") }')
    echo "requisições HTTP em claro: ${reqs:-nenhuma}"
    frames() { ts -Y "$1" -T fields -e frame.number 2>/dev/null | paste -sd, -; }
    f=$(frames 'urlencoded-form.key == "senha"')
    [ -n "$f" ] && echo "senha legível: SIM, frame(s) $f (Wireshark: urlencoded-form)" \
                || echo "senha legível: NÃO"
    f=$(frames 'http.cookie or http.set_cookie')
    [ -n "$f" ] && echo "cookie de sessão legível: SIM, frame(s) $f (Wireshark: http.cookie or http.set_cookie)" \
                || echo "cookie de sessão legível: NÃO"
    exit 0
fi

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

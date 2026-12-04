#!/bin/sh
# mostra o que dá pra ler de um pcap com tráfego TLS (Módulo 2)
# uso: analisar_tls.sh [-c] arquivo.pcap
#   sem -c: resumo curto, para o terminal (o handshake em si se vê no Wireshark)
#   com -c: relatório completo (as demonstrações gravam em evidencias/*-analise.txt)
# a porta 8080 (administração) também é tratada como TLS
[ "$1" = -c ] && { completo=1; shift; }
arq="$1"
if [ -z "$arq" ] || [ ! -r "$arq" ]; then
    echo "arquivo não encontrado: ${arq:-<vazio>} (use NOME=<arquivo_sem_pcap>)" >&2
    exit 1
fi
ts() { tshark -r "$arq" -d tcp.port==8080,tls "$@"; }

if [ -z "$completo" ]; then
    pacotes=$(tcpdump -r "$arq" -nn 2>/dev/null | wc -l)
    conexoes=$(tshark -r "$arq" -q -z conv,tcp 2>/dev/null | grep -c '<->')
    echo "$pacotes pacotes, $conexoes conexão(ões) TCP"
    # no 1.3 a versão real vem na extensão supported_versions do Server Hello
    v=$(ts -Y "tls.handshake.type == 2" -T fields -e tls.handshake.extensions.supported_version \
           -e tls.handshake.version 2>/dev/null | head -1 | tr '\t' ' ' | awk '{print $1}')
    case "$v" in 0x0304) v="TLS 1.3" ;; 0x0303) v="TLS 1.2" ;; esac
    hs=$(ts -Y "tls.handshake.type == 2 || tls.handshake.type == 12" -O tls -V 2>/dev/null)
    cifra=$(echo "$hs" | sed -n 's/.*Cipher Suite: \([^ ]*\).*/\1/p' | head -1)
    grupo=$(echo "$hs" | sed -n 's/.*\(Key Share Entry: Group\|Named Curve\): \([^ ,]*\).*/\2/p' | head -1)
    [ -n "$v" ] && echo "negociado: $v, $cifra, grupo $grupo (Wireshark: tls.handshake.type == 2)" \
                || echo "negociado: nenhum Server Hello na captura"
    sni=$(ts -Y "tls.handshake.type == 1" -T fields -e tls.handshake.extensions_server_name 2>/dev/null | sort -u | paste -sd, -)
    echo "nome do servidor (SNI) em claro no Client Hello: ${sni:-nenhum}"
    f=$(ts -Y "tls.handshake.type == 11" -T fields -e frame.number 2>/dev/null | paste -sd, -)
    [ -n "$f" ] && echo "certificado em claro: SIM, frame(s) $f (Wireshark: tls.handshake.type == 11)" \
                || echo "certificado em claro: NÃO (TLS 1.3 cifra tudo depois do Server Hello)"
    echo "pacotes com Application Data (cifrado): $(ts -Y tls.app_data 2>/dev/null | wc -l)"
    n=$(tcpdump -r "$arq" -nn -A 2>/dev/null | grep -cE 'senha=|usuario=|sessao=|Set-Cookie|POST /login|area-protegida')
    [ "$n" -eq 0 ] && echo "senha, cookie ou HTTP legível: NÃO" \
                   || echo "senha, cookie ou HTTP legível: SIM ($n ocorrências)"
    exit 0
fi

titulo() {
    echo "-----------------------------------------------------------"
    echo "$1"
    echo "-----------------------------------------------------------"
}

titulo "1) Conversas TCP"
tshark -r "$arq" -q -z conv,tcp 2>/dev/null | grep '<->'

titulo "2) Registros TLS (o que o Wireshark consegue identificar)"
ts -Y tls -T fields -E separator='|' \
    -e frame.number -e ip.src -e ip.dst -e _ws.col.Info 2>/dev/null

titulo "3) Client Hello (vai em claro)"
ts -Y "tls.handshake.type == 1" -T fields -E header=y -E separator='|' \
    -e frame.number -e tls.handshake.extensions_server_name \
    -e tls.handshake.extensions.supported_version \
    -e tls.handshake.extensions_key_share_group 2>/dev/null

titulo "4) Server Hello: versão, cifra e grupo escolhidos"
ts -Y "tls.handshake.type == 2" -T fields -E header=y -E separator='|' \
    -e frame.number -e tls.handshake.version \
    -e tls.handshake.extensions.supported_version \
    -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group 2>/dev/null
echo "em texto (TLS 1.2 mostra também a curva do ServerKeyExchange):"
ts -Y "tls.handshake.type == 2 || tls.handshake.type == 12" -O tls -V 2>/dev/null \
    | grep -E 'Cipher Suite:|Supported Version:|Key Share Entry|Named Curve:' \
    | sed 's/^ */  /' | sort | uniq -c
echo "(0x0304 = TLS 1.3, 0x0303 = TLS 1.2; no 1.3 o campo version fica 0x0303 e a versão"
echo " real vai na extensão supported_versions; grupo 29 = x25519)"

titulo "5) Certificado do servidor visível na captura?"
ncert=$(ts -Y "tls.handshake.type == 11" 2>/dev/null | wc -l)
if [ "$ncert" -gt 0 ]; then
    echo "SIM, em $ncert pacote(s) (TLS 1.2: o Certificate vai antes das chaves estarem prontas)"
    ts -Y "tls.handshake.type == 11" -T fields -E separator='|' \
        -e frame.number -e x509sat.uTF8String -e x509ce.dNSName 2>/dev/null
else
    echo "NÃO: nenhuma mensagem Certificate em claro (TLS 1.3: tudo depois do Server Hello é cifrado)"
fi

titulo "6) Registros Application Data (conteúdo cifrado)"
napp=$(ts -Y tls.app_data 2>/dev/null | wc -l)
echo "$napp pacote(s) com Application Data. Primeiros (tamanho dos registros):"
ts -Y tls.app_data -T fields -E separator='|' \
    -e frame.number -e ip.src -e tls.record.length 2>/dev/null | head -10

titulo "7) Procurando texto claro da aplicação"
nhttp=$(ts -Y http 2>/dev/null | wc -l)
echo "mensagens HTTP decodificadas pelo tshark: $nhttp"
for padrao in 'senha=' 'usuario=' 'sessao=' 'Set-Cookie' 'POST /login' 'area-protegida'; do
    n=$(tcpdump -r "$arq" -nn -A 2>/dev/null | grep -c "$padrao")
    echo "  '$padrao': $n ocorrência(s)"
done

titulo "8) Follow TCP Stream da primeira conexão (comparar com o M1)"
tshark -r "$arq" -q -z follow,tcp,ascii,0 2>/dev/null | head -40

#!/bin/sh
# mostra o que dá pra ler de um pcap com tráfego TLS (Módulo 2)
# uso: analisar_tls.sh arquivo.pcap
# a porta 8080 (administração) também é tratada como TLS
arq="$1"
T="tshark -r $arq -d tcp.port==8080,tls"

if [ ! -f "$arq" ]; then
    echo "uso: $0 arquivo.pcap" >&2
    exit 2
fi

titulo() {
    echo "-----------------------------------------------------------"
    echo "$1"
    echo "-----------------------------------------------------------"
}

titulo "1) Conversas TCP"
tshark -r "$arq" -q -z conv,tcp 2>/dev/null | grep '<->'

titulo "2) Registros TLS (o que o Wireshark consegue identificar)"
$T -Y tls -T fields -E separator='|' \
    -e frame.number -e ip.src -e ip.dst -e _ws.col.Info 2>/dev/null

titulo "3) Client Hello (vai em claro)"
$T -Y "tls.handshake.type == 1" -T fields -E header=y -E separator='|' \
    -e frame.number -e tls.handshake.extensions_server_name \
    -e tls.handshake.extensions.supported_version \
    -e tls.handshake.extensions_key_share_group 2>/dev/null

titulo "4) Server Hello: versão, cifra e grupo escolhidos"
$T -Y "tls.handshake.type == 2" -T fields -E header=y -E separator='|' \
    -e frame.number -e tls.handshake.version \
    -e tls.handshake.extensions.supported_version \
    -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group 2>/dev/null
echo "em texto (TLS 1.2 mostra também a curva do ServerKeyExchange):"
$T -Y "tls.handshake.type == 2 || tls.handshake.type == 12" -O tls -V 2>/dev/null \
    | grep -E 'Cipher Suite:|Supported Version:|Key Share Entry|Named Curve:' \
    | sed 's/^ */  /' | sort | uniq -c
echo "(0x0304 = TLS 1.3, 0x0303 = TLS 1.2; no 1.3 o campo version fica 0x0303 e a versão"
echo " real vai na extensão supported_versions; grupo 29 = x25519)"

titulo "5) Certificado do servidor visível na captura?"
ncert=$($T -Y "tls.handshake.type == 11" 2>/dev/null | wc -l)
if [ "$ncert" -gt 0 ]; then
    echo "SIM, em $ncert pacote(s) (TLS 1.2: o Certificate vai antes das chaves estarem prontas)"
    $T -Y "tls.handshake.type == 11" -T fields -E separator='|' \
        -e frame.number -e x509sat.uTF8String -e x509ce.dNSName 2>/dev/null
else
    echo "NÃO: nenhuma mensagem Certificate em claro (TLS 1.3: tudo depois do Server Hello é cifrado)"
fi

titulo "6) Registros Application Data (conteúdo cifrado)"
napp=$($T -Y tls.app_data 2>/dev/null | wc -l)
echo "$napp pacote(s) com Application Data. Primeiros (tamanho dos registros):"
$T -Y tls.app_data -T fields -E separator='|' \
    -e frame.number -e ip.src -e tls.record.length 2>/dev/null | head -10

titulo "7) Procurando texto claro da aplicação"
nhttp=$($T -Y http 2>/dev/null | wc -l)
echo "mensagens HTTP decodificadas pelo tshark: $nhttp"
for padrao in 'senha=' 'usuario=' 'sessao=' 'Set-Cookie' 'POST /login' 'area-protegida'; do
    n=$(tcpdump -r "$arq" -nn -A 2>/dev/null | grep -c "$padrao")
    echo "  '$padrao': $n ocorrência(s)"
done

titulo "8) Follow TCP Stream da primeira conexão (comparar com o M1)"
tshark -r "$arq" -q -z follow,tcp,ascii,0 2>/dev/null | head -40

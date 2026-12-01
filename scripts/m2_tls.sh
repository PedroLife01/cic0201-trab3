#!/bin/sh
# Módulo 2: certificado, validação, redirecionamento/HSTS e captura do login por TLS 1.3 e 1.2
# rodar com o lab no cenário protegido (make protegido)
set -e

DC="docker compose"
DONO="-e HOST_UID=$(id -u) -e HOST_GID=$(id -g)"
CA=/certs/ca.crt
LOGIN="usuario=alice&senha=SenhaSecreta123"

cenario=$($DC exec -T web printenv CENARIO 2>/dev/null || true)
if [ "$cenario" != "protegido" ]; then
    echo "o web está no cenário '$cenario'; rode 'make protegido' antes" >&2
    exit 1
fi

cli() {
    $DC exec -T cliente-comum sh -c "$1"
}

passo() {
    echo
    echo "== $1"
}

passo "1) certificado apresentado pelo servidor (openssl s_client)"
cli "openssl s_client -connect web.lab:443 -servername web.lab -CAfile $CA </dev/null 2>/dev/null \
     | openssl x509 -noout -subject -issuer -dates -ext subjectAltName,basicConstraints,extendedKeyUsage"
cli "openssl s_client -brief -connect web.lab:443 -servername web.lab -CAfile $CA -verify_return_error </dev/null 2>&1 \
     | grep -E 'Protocol|Ciphersuite|Peer|Verification|group|Signature'" || true

passo "2) validação do certificado"
echo "-- a) curl com a CA do lab"
cli "curl -s -o /dev/null -w 'HTTP %{http_code}, verificação=%{ssl_verify_result}\n' --cacert $CA https://web.lab/"

echo "-- b) curl sem a CA do lab (a CA não está no repositório do sistema)"
cli "curl -sS -o /dev/null https://web.lab/; echo \"código de saída do curl: \$?\"" 2>&1 || true

echo "-- c) curl com a CA certa mas nome errado (outro.lab aponta para o mesmo servidor)"
cli "curl -sS -o /dev/null --cacert $CA --resolve outro.lab:443:10.10.2.10 https://outro.lab/; echo \"código de saída do curl: \$?\"" 2>&1 || true

echo "-- d) curl pelo IP (o certificado só tem DNS:web.lab no SAN)"
cli "curl -sS -o /dev/null --cacert $CA https://10.10.2.10/; echo \"código de saída do curl: \$?\"" 2>&1 || true

echo "-- e) openssl s_client sem a CA"
cli "openssl s_client -connect web.lab:443 -servername web.lab -verify_return_error </dev/null 2>&1 \
     | grep -iE 'verify (error|return)|error' | head -3" || true

echo "-- f) openssl s_client com a CA e nome errado"
cli "openssl s_client -connect web.lab:443 -servername web.lab -CAfile $CA -verify_hostname outro.lab \
     -verify_return_error </dev/null 2>&1 | grep -iE 'verify (error|return)|error' | head -3" || true

passo "3) redirecionamento HTTP -> HTTPS e HSTS"
echo "-- http://web.lab/area-protegida"
cli "curl -s -D - -o /dev/null http://web.lab/area-protegida | grep -iE '^(HTTP|Location|Server)'"
echo "-- https://web.lab/"
cli "curl -s -D - -o /dev/null --cacert $CA https://web.lab/ | grep -iE '^(HTTP|Strict-Transport|Server|X-)'"
echo "-- curl guardando o HSTS: a 2ª requisição por http:// já sai em https:// sem passar pela porta 80"
cli "rm -f /tmp/hsts.txt
     curl -s -o /dev/null --hsts /tmp/hsts.txt --cacert $CA https://web.lab/
     grep -v '^#' /tmp/hsts.txt
     curl -sv -o /dev/null --hsts /tmp/hsts.txt --cacert $CA http://web.lab/ 2>&1 \
       | grep -iE 'hsts|Connected to|^< HTTP'"

passo "4) login capturado no firewall, TLS 1.3 e TLS 1.2"
for versao in 1.3 1.2; do
    sufixo=$(echo "$versao" | tr -d .)
    NOME="m2-login-tls$sufixo"
    if [ "$versao" = "1.3" ]; then
        opcoes="--tlsv1.3"
    else
        opcoes="--tlsv1.2 --tls-max 1.2"
    fi

    echo "-- TLS $versao: captura em evidencias/$NOME.pcap"
    $DC exec $DONO captura sh /captura/capturar.sh iniciar "$NOME" clientes tcp port 443
    cli "rm -f /tmp/cookies
         curl -s -o /dev/null -w 'POST /login -> %{http_code}\n' $opcoes --cacert $CA -c /tmp/cookies \
              -A 'Mozilla/5.0 (cliente-comum)' -d '$LOGIN' https://web.lab/login
         curl -s $opcoes --cacert $CA -b /tmp/cookies -A 'Mozilla/5.0 (cliente-comum)' https://web.lab/area-protegida
         echo
         echo 'cookie guardado pelo curl (TRUE na 4ª coluna = Secure):'
         grep sessao /tmp/cookies"
    $DC exec $DONO captura sh /captura/capturar.sh parar
    $DC exec -T captura sh /captura/analisar_tls.sh "/evidencias/$NOME.pcap" | tee "evidencias/$NOME-analise.txt"
done

echo
echo "pronto: evidencias/m2-login-tls13.pcap e evidencias/m2-login-tls12.pcap (abrir no Wireshark)"

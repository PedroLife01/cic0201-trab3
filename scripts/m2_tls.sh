#!/bin/sh
# Módulo 2: certificado, validação, redirecionamento/HSTS e login capturado em TLS 1.3 e 1.2
# (cenário protegido). O terminal mostra só o resumo; o tráfego fica em
# evidencias/m2-login-tls13.pcap e m2-login-tls12.pcap (Wireshark) e a análise completa
# em evidencias/m2-login-tls1x-analise.txt
set -e
. scripts/comum.sh
[ "$cenario" = protegido ] || { echo "rode 'make protegido' antes" >&2; exit 1; }
S="openssl s_client -connect web.lab:443 -servername web.lab"
# código de saída do curl (60 = certificado não validado)
rc_curl() { cli "curl -s -o /dev/null $1; echo \$?"; }

echo "M2 - TLS, cenário $cenario ($URL)"

passo "certificado apresentado pelo servidor"
cert=$(cli "$S -CAfile $CA </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -enddate -ext subjectAltName -nameopt RFC2253")
info "para:       $(echo "$cert" | sed -n 's/^subject=\([^,]*\).*/\1/p') ($(echo "$cert" | sed -n 's/^ *\(DNS:.*\)/\1/p'))"
info "emitido por $(echo "$cert" | sed -n 's/^issuer=\([^,]*\).*/\1/p'), válido até $(echo "$cert" | sed -n 's/^notAfter=//p')"
b=$(cli "$S -brief -CAfile $CA -verify_return_error </dev/null 2>&1")
proto=$(echo "$b" | sed -n 's/^Protocol version: //p')
cifra=$(echo "$b" | sed -n 's/^Ciphersuite: //p')
resultado "verificação com a CA do lab ($proto, $cifra)" "$(echo "$b" | sed -n 's/^Verification: //p')" OK

passo "validação do certificado pelo curl"
codigo "com a CA do lab" "$(cli "$CURL -o /dev/null -w '%{http_code}' https://web.lab/")" 200
resultado "sem a CA do lab, curl recusa" "código $(rc_curl https://web.lab/)" "código 60"
resultado "nome errado (outro.lab), curl recusa" "código $(rc_curl "--cacert $CA --resolve outro.lab:443:10.10.2.10 https://outro.lab/")" "código 60"
resultado "pelo IP 10.10.2.10, curl recusa" "código $(rc_curl "--cacert $CA https://10.10.2.10/")" "código 60"

passo "redirecionamento HTTP -> HTTPS e HSTS"
resultado "http://web.lab/area-protegida" "$(cli "curl -s -o /dev/null -w '%{http_code} -> %{redirect_url}' http://web.lab/area-protegida")" "301 -> https://web.lab/area-protegida"
hsts=$(cli "$CURL -D - -o /dev/null https://web.lab/" | sed -n 's/^[Ss]trict-[Tt]ransport-[Ss]ecurity: //p')
[ -n "$hsts" ] && deu_ok "HSTS na resposta HTTPS: $hsts" || falhou "HSTS ausente na resposta HTTPS"
r=$(cli "rm -f /tmp/hsts; $CURL -o /dev/null --hsts /tmp/hsts https://web.lab/
         $CURL -o /dev/null --hsts /tmp/hsts -w '%{url_effective} porta %{remote_port}' http://web.lab/")
resultado "com o HSTS guardado, http://web.lab/ vai direto para" "$r" "https://web.lab/ porta 443"

for v in 13 12; do
    NOME=m2-login-tls$v
    [ $v = 13 ] && TLS="--tlsv1.3" || TLS="--tlsv1.2 --tls-max 1.2"
    passo "login em TLS 1.${v#1} (captura no firewall, porta 443)"
    inicia_captura $NOME clientes tcp port 443
    set -- $(cli "rm -f /tmp/c; $CURL $TLS -o /dev/null -w '%{http_code}\n' -c /tmp/c -d '$LOGIN' https://web.lab/login
                  $CURL $TLS -o /dev/null -w '%{http_code}\n' -b /tmp/c https://web.lab/area-protegida
                  awk '/sessao/ {print \$4}' /tmp/c")
    para_captura
    codigo "POST /login (alice)" "$1" 303
    codigo "GET /area-protegida com o cookie" "$2" 200
    resultado "cookie de sessão marcado como Secure" "${3:-nada}" TRUE
    $CAP/analisar_tls.sh -c /evidencias/$NOME.pcap > evidencias/$NOME-analise.txt
    echo "            na captura (completo em evidencias/$NOME-analise.txt):"
    $CAP/analisar_tls.sh /evidencias/$NOME.pcap | sed 's/^/            /'
done

resumo M2

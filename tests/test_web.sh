#!/bin/sh
# testes do servidor web e do TLS (Módulo 2); precisa do lab no ar, confere o cenário atual
. scripts/comum.sh
echo "-- cenário: $cenario"
cod() { cli "curl -s -o /dev/null -w '%{http_code}' --max-time 5 $1"; }
# código de saída do curl (60 = certificado não validado)
rc() { cli "curl -s -o /dev/null --max-time 5 $1; echo \$?"; }
cabecalhos() { cli "curl -s -D - -o /dev/null --cacert $CA $1"; }

echo "-- certificados"
checa "certificado do web.lab é válido para a CA do lab" \
    openssl verify -CAfile certs/ca/ca.crt -purpose sslserver -verify_hostname web.lab certs/web/web.lab.crt
checa "chave da CA não está em nenhum container" sh -c "! $DC exec -T web test -e /certs/ca.key && ! $DC exec -T cliente-comum test -e /certs/ca.key"
checa "clientes não têm a chave do servidor" sh -c "! $DC exec -T cliente-comum test -e /certs/web.lab.key"
checa "clientes têm o ca.crt" $DC exec -T cliente-comum test -s $CA
checa "nginx -t" $DC exec -T web nginx -t

if [ "$cenario" = inseguro ]; then
    igual "http://web.lab/" "$(cod http://web.lab/)" 200
    igual "http://web.lab:8080/status" "$(cod http://web.lab:8080/status)" 200
    igual "porta 443 fechada" "$(cod "--cacert $CA https://web.lab/")" 000
    fim
fi

echo "-- HTTP -> HTTPS"
igual "http redireciona para https" "$(cli "curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://web.lab/area-protegida?x=1")" "301 https://web.lab/area-protegida?x=1"
igual "redirecionamento ignora o Host do cliente" "$(cli "curl -s -o /dev/null -w '%{redirect_url}' -H 'Host: evil.example' http://10.10.2.10/")" "https://web.lab/"

echo "-- HTTPS"
igual "https://web.lab/ com a CA" "$(cod "--cacert $CA https://web.lab/")" 200
case "$(cabecalhos https://web.lab/)" in *"Strict-Transport-Security: max-age=31536000"*) ok "HSTS no HTTPS" ;; *) falha "sem HSTS no HTTPS" ;; esac
case "$(cli "curl -s -D - -o /dev/null http://web.lab/")" in *Strict-Transport*) falha "HSTS no HTTP" ;; *) ok "sem HSTS no HTTP" ;; esac
case "$(cabecalhos https://web.lab/)" in *"Server: nginx"[0-9/]*) falha "Server com versão" ;; *) ok "Server sem versão" ;; esac
igual "sem a CA o curl recusa" "$(rc https://web.lab/)" 60
igual "nome errado o curl recusa" "$(rc "--cacert $CA --resolve outro.lab:443:10.10.2.10 https://outro.lab/")" 60

p=$(cli "openssl s_client -brief -connect web.lab:443 -servername web.lab -CAfile $CA -verify_return_error </dev/null 2>&1 | grep 'Protocol version'")
case "$p" in *TLSv1.3*) ok "negocia TLS 1.3 por padrão" ;; *) falha "versão negociada: '$p'" ;; esac
igual "aceita TLS 1.2" "$(cod "--tlsv1.2 --tls-max 1.2 --cacert $CA https://web.lab/")" 200
checa "recusa TLS 1.1" sh -c "! $DC exec -T cliente-comum openssl s_client -connect web.lab:443 -tls1_1 -cipher DEFAULT@SECLEVEL=0 </dev/null"
checa "recusa cifra sem sigilo futuro (RSA estático)" sh -c "! $DC exec -T cliente-comum openssl s_client -connect web.lab:443 -tls1_2 -cipher AES128-GCM-SHA256 </dev/null"

echo "-- login e administração"
case "$(cli "$CURL -o /dev/null -D - -d '$LOGIN' https://web.lab/login")" in *Set-Cookie:*Secure*) ok "cookie de sessão com Secure" ;; *) falha "cookie sem Secure" ;; esac
igual "cliente-admin -> https://web.lab:8080/status" "$($DC exec -T cliente-admin curl -s -o /dev/null -w '%{http_code}' --cacert $CA https://web.lab:8080/status)" 200
fim

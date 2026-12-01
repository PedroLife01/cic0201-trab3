#!/bin/sh
# testes do servidor web e do TLS (Módulo 2); precisa do lab no ar
# confere o cenário que estiver rodando (inseguro ou protegido)
DC="docker compose"
CA=/certs/ca.crt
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

# roda no cliente-comum (ou no container do 1º argumento se começar com @)
cli() {
    c=cliente-comum
    case "$1" in @*) c="${1#@}"; shift ;; esac
    $DC exec -T "$c" sh -c "$1" 2> /dev/null
}

codigo() {
    cli "$@" | tr -d '\r'
}

cenario=$($DC exec -T web printenv CENARIO 2>/dev/null)
[ "$cenario" = "protegido" ] || cenario=inseguro
echo "-- cenário: $cenario"

echo "-- certificados"
checa "certificado do web.lab é válido para a CA do lab" \
    openssl verify -CAfile certs/ca/ca.crt -purpose sslserver -verify_hostname web.lab certs/web/web.lab.crt
checa "SAN tem DNS:web.lab" sh -c "openssl x509 -in certs/web/web.lab.crt -noout -ext subjectAltName | grep -q 'DNS:web.lab'"
checa "chave da CA não está em nenhum container" sh -c "! $DC exec -T web test -e /certs/ca.key && ! $DC exec -T cliente-comum test -e /certs/ca.key"
checa "clientes não têm a chave do servidor" sh -c "! $DC exec -T cliente-comum test -e /certs/web.lab.key"
checa "clientes têm o ca.crt" $DC exec -T cliente-comum test -s $CA

echo "-- nginx"
checa "nginx -t" $DC exec -T web nginx -t

if [ "$cenario" = "inseguro" ]; then
    c=$(codigo "curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://web.lab/")
    [ "$c" = "200" ] && ok "http://web.lab/ -> 200" || falha "http://web.lab/ -> '$c'"
    c=$(codigo "curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://web.lab:8080/status")
    [ "$c" = "200" ] && ok "http://web.lab:8080/status -> 200" || falha "http://web.lab:8080/status -> '$c'"
    checa "porta 443 fechada no inseguro" sh -c "! $DC exec -T cliente-comum curl -s --max-time 5 --cacert $CA https://web.lab/"
    echo "-- $falhas falha(s)"
    [ "$falhas" -eq 0 ]
    exit
fi

echo "-- HTTP -> HTTPS"
c=$(codigo "curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 5 http://web.lab/area-protegida?x=1")
[ "$c" = "301 https://web.lab/area-protegida?x=1" ] && ok "http redireciona para https ($c)" || falha "redirecionamento: '$c'"
c=$(codigo "curl -s -o /dev/null -w '%{redirect_url}' --max-time 5 -H 'Host: evil.example' http://10.10.2.10/")
[ "$c" = "https://web.lab/" ] && ok "redirecionamento ignora o Host do cliente" || falha "redirecionamento com Host forjado: '$c'"

echo "-- HTTPS"
c=$(codigo "curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert $CA https://web.lab/")
[ "$c" = "200" ] && ok "https://web.lab/ com a CA -> 200" || falha "https://web.lab/ -> '$c'"
checa "HSTS no HTTPS" sh -c "$DC exec -T cliente-comum curl -s -D - -o /dev/null --cacert $CA https://web.lab/ | grep -qi '^Strict-Transport-Security: max-age=31536000'"
checa "sem HSTS no HTTP" sh -c "! $DC exec -T cliente-comum curl -s -D - -o /dev/null http://web.lab/ | grep -qi '^Strict-Transport-Security'"
checa "Server sem versão" sh -c "$DC exec -T cliente-comum curl -s -D - -o /dev/null --cacert $CA https://web.lab/ | grep -qi '^Server: nginx.\$'"

rc=$(cli "curl -s -o /dev/null --max-time 5 https://web.lab/; echo \$?" | tr -d '\r')
[ "$rc" = "60" ] && ok "sem a CA o curl recusa (60)" || falha "sem a CA: curl saiu com '$rc'"
rc=$(cli "curl -s -o /dev/null --max-time 5 --cacert $CA --resolve outro.lab:443:10.10.2.10 https://outro.lab/; echo \$?" | tr -d '\r')
[ "$rc" = "60" ] && ok "nome errado o curl recusa (60)" || falha "nome errado: curl saiu com '$rc'"

p=$(cli "openssl s_client -brief -connect web.lab:443 -servername web.lab -CAfile $CA -verify_return_error </dev/null 2>&1 | grep 'Protocol version'")
case "$p" in *TLSv1.3*) ok "negocia TLS 1.3 por padrão" ;; *) falha "versão negociada: '$p'" ;; esac
c=$(codigo "curl -s -o /dev/null -w '%{http_code}' --max-time 5 --tlsv1.2 --tls-max 1.2 --cacert $CA https://web.lab/")
[ "$c" = "200" ] && ok "aceita TLS 1.2 (--tls-max 1.2)" || falha "TLS 1.2 -> '$c'"
checa "recusa TLS 1.1" sh -c "! $DC exec -T cliente-comum openssl s_client -connect web.lab:443 -tls1_1 -cipher DEFAULT@SECLEVEL=0 </dev/null"
checa "recusa cifra sem sigilo futuro (RSA estático)" sh -c "! $DC exec -T cliente-comum openssl s_client -connect web.lab:443 -tls1_2 -cipher AES128-GCM-SHA256 </dev/null"

echo "-- login por HTTPS"
cookie=$(cli "curl -s -o /dev/null -D - --cacert $CA -d 'usuario=alice&senha=SenhaSecreta123' https://web.lab/login | grep -i '^Set-Cookie'")
case "$cookie" in *Secure*) ok "cookie de sessão com Secure" ;; *) falha "Set-Cookie: '$cookie'" ;; esac

echo "-- administração (8080)"
c=$(codigo "@cliente-admin" "curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert $CA https://web.lab:8080/status")
[ "$c" = "200" ] && ok "cliente-admin -> https://web.lab:8080/status 200" || falha "cliente-admin 8080 -> '$c'"

echo "-- $falhas falha(s)"
[ "$falhas" -eq 0 ]

#!/bin/sh
# Módulo 3: autenticação (acessos autorizados e não autorizados) e integridade com HMAC
# funciona nos dois cenários (no protegido vai por HTTPS)
# uso: sh scripts/m3_autenticacao.sh [auth|hmac]   (sem argumento roda as duas partes)
DC="docker compose"
CA=/certs/ca.crt
PARTE="${1:-tudo}"

cenario=$($DC exec -T web printenv CENARIO 2>/dev/null)
[ "$cenario" = "protegido" ] || cenario=inseguro
if [ "$cenario" = "protegido" ]; then
    URL=https://web.lab
else
    URL=http://web.lab
fi
CURL="curl -s --cacert $CA"

# mostra o comando e roda no cliente-comum
roda() {
    printf '$ %s\n' "$1"
    $DC exec -T cliente-comum sh -c "$1" 2>&1 | sed 's/^/    /'
}

passo() {
    echo
    echo "== $1"
}

echo "M3, cenário $cenario ($URL)"

if [ "$PARTE" != "hmac" ]; then
    passo "senha guardada na app (hash Argon2id, sem a senha em texto claro)"
    $DC exec -T app grep -o '"alice": "[^"]*"' /app/app.py | sed 's/^/    /'
    if $DC exec -T app grep -q SenhaSecreta123 /app/app.py; then
        echo "    a senha aparece em texto claro no app.py"
    else
        echo "    a senha não aparece em texto claro no app.py"
    fi

    passo "1) acesso autorizado: login com a senha certa e área protegida com o cookie"
    roda "rm -f /tmp/c; $CURL -o /dev/null -D - -c /tmp/c -d 'usuario=alice&senha=SenhaSecreta123' $URL/login | grep -iE '^(HTTP|Location|Set-Cookie)'"
    roda "$CURL -w '\n[HTTP %{http_code}]\n' -b /tmp/c $URL/area-protegida"

    passo "2) acessos não autorizados"
    roda "$CURL -w '\n[HTTP %{http_code}]\n' -d 'usuario=alice&senha=errada' $URL/login"
    roda "$CURL -w '\n[HTTP %{http_code}]\n' -d 'usuario=mallory&senha=SenhaSecreta123' $URL/login"
    roda "$CURL -w '\n[HTTP %{http_code}]\n' $URL/area-protegida"
    roda "$CURL -w '\n[HTTP %{http_code}]\n' -H 'Cookie: sessao=00000000000000000000000000000000' $URL/area-protegida"
fi

if [ "$PARTE" != "auth" ]; then
    passo "3) integridade: a app emite uma mensagem com HMAC-SHA256(HMAC_CHAVE, mensagem)"
    roda "rm -f /tmp/c; $CURL -o /dev/null -c /tmp/c -d 'usuario=alice&senha=SenhaSecreta123' $URL/login; $CURL -b /tmp/c $URL/mensagem | tee /tmp/m"
    m=$($DC exec -T cliente-comum sed -n 's/^mensagem: //p' /tmp/m | tr -d '\r')
    h=$($DC exec -T cliente-comum sed -n 's/^hmac-sha256: //p' /tmp/m | tr -d '\r')
    if [ -z "$m" ] || [ -z "$h" ]; then
        echo "não veio mensagem/HMAC da app" >&2
        exit 1
    fi
    alterada=$(echo "$m" | sed 's/valor=100\.00/valor=900.00/')

    verifica() {
        roda "$CURL -w '[HTTP %{http_code}]\n' --data-urlencode 'mensagem=$1' --data-urlencode 'hmac=$2' $URL/verificar"
    }

    passo "4) antes de alterar: mensagem e HMAC originais"
    verifica "$m" "$h"

    passo "5) depois de alterar: valor 100.00 -> 900.00, mesmo HMAC"
    echo "    original: $m"
    echo "    alterada: $alterada"
    verifica "$alterada" "$h"

    passo "6) atacante sem a chave recalcula o HMAC da mensagem alterada com outra chave"
    falso=$(printf '%s' "$alterada" | openssl dgst -sha256 -hmac "chave-do-atacante" | sed 's/^.*= //')
    echo "    hmac forjado: $falso"
    verifica "$alterada" "$falso"

    passo "7) conferência fora da app: o mesmo HMAC calculado no host com openssl e a HMAC_CHAVE"
    chave=$($DC exec -T app printenv HMAC_CHAVE | tr -d '\r')
    local_h=$(printf '%s' "$m" | openssl dgst -sha256 -hmac "$chave" | sed 's/^.*= //')
    echo "    app:     $h"
    echo "    openssl: $local_h"
    [ "$local_h" = "$h" ] && echo "    iguais" || echo "    DIFERENTES"
fi

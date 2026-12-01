#!/bin/sh
# testes da aplicação (Módulo 3): autenticação, hash Argon2, HEAD e integridade com HMAC
# precisa do lab no ar; confere o cenário que estiver rodando (inseguro ou protegido)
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

# roda no cliente-comum e tira o \r
cli() {
    $DC exec -T cliente-comum sh -c "$1" 2> /dev/null | tr -d '\r'
}

# compara o resultado com o esperado
igual() {
    if [ "$2" = "$3" ]; then ok "$1 ($2)"; else falha "$1: esperado '$3', veio '$2'"; fi
}

cenario=$($DC exec -T web printenv CENARIO 2>/dev/null)
[ "$cenario" = "protegido" ] || cenario=inseguro
if [ "$cenario" = "protegido" ]; then
    URL=https://web.lab
else
    URL=http://web.lab
fi
CURL="curl -s --max-time 5 --cacert $CA"
COD="$CURL -o /dev/null -w '%{http_code}'"
echo "-- cenário: $cenario ($URL)"

echo "-- senhas"
checa "senha não está em texto claro no app.py" sh -c "! $DC exec -T app grep -q SenhaSecreta123 /app/app.py"
checa "hash da senha é Argon2id" $DC exec -T app grep -qF '"alice": "$argon2id$' /app/app.py

echo "-- login"
r=$(cli "rm -f /tmp/t; $CURL -o /dev/null -D - -c /tmp/t -d 'usuario=alice&senha=SenhaSecreta123' $URL/login")
igual "senha certa" "$(echo "$r" | head -1 | cut -d' ' -f2)" 303
case "$r" in *"Location: /area-protegida"*) ok "redireciona para /area-protegida" ;; *) falha "sem Location: /area-protegida" ;; esac
cookie=$(echo "$r" | grep -i '^Set-Cookie')
case "$cookie" in *sessao=*HttpOnly*) ok "cookie sessao com HttpOnly" ;; *) falha "Set-Cookie: '$cookie'" ;; esac
igual "senha errada" "$(cli "$COD -d 'usuario=alice&senha=errada' $URL/login")" 401
igual "usuário inexistente" "$(cli "$COD -d 'usuario=mallory&senha=SenhaSecreta123' $URL/login")" 401
igual "senha vazia" "$(cli "$COD -d 'usuario=alice&senha=' $URL/login")" 401

echo "-- área protegida"
igual "com o cookie da sessão" "$(cli "$COD -b /tmp/t $URL/area-protegida")" 200
igual "sem cookie" "$(cli "$COD $URL/area-protegida")" 401
igual "com cookie forjado" "$(cli "$COD -H 'Cookie: sessao=00000000000000000000000000000000' $URL/area-protegida")" 401

echo "-- HEAD"
igual "HEAD /" "$(cli "$COD -I $URL/")" 200
igual "HEAD /area-protegida sem sessão" "$(cli "$COD -I $URL/area-protegida")" 401
igual "HEAD /area-protegida com sessão" "$(cli "$COD -I -b /tmp/t $URL/area-protegida")" 200
igual "HEAD não manda corpo" "$(cli "$CURL -I -o /dev/null -w '%{size_download}' $URL/")" 0

echo "-- integridade (HMAC)"
igual "/mensagem sem sessão" "$(cli "$COD $URL/mensagem")" 401
resp=$(cli "$CURL -b /tmp/t $URL/mensagem")
m=$(echo "$resp" | sed -n 's/^mensagem: //p')
h=$(echo "$resp" | sed -n 's/^hmac-sha256: //p')
if [ -n "$m" ] && [ -n "$h" ]; then
    ok "/mensagem com sessão devolve mensagem e HMAC"
else
    falha "/mensagem: '$resp'"
fi
chave=$($DC exec -T app printenv HMAC_CHAVE | tr -d '\r')
esperado=$(printf '%s' "$m" | openssl dgst -sha256 -hmac "$chave" | sed 's/^.*= //')
igual "HMAC é HMAC-SHA256 com a HMAC_CHAVE" "$h" "$esperado"

verifica() {
    cli "$COD --data-urlencode 'mensagem=$1' --data-urlencode 'hmac=$2' $URL/verificar"
}
alterada=$(echo "$m" | sed 's/valor=100\.00/valor=900.00/')
forjado=$(printf '%s' "$alterada" | openssl dgst -sha256 -hmac outra-chave | sed 's/^.*= //')
igual "mensagem original aceita" "$(verifica "$m" "$h")" 200
igual "mensagem alterada recusada" "$(verifica "$alterada" "$h")" 400
case "$h" in *a) h2="${h%?}b" ;; *) h2="${h%?}a" ;; esac
igual "HMAC com um caractere trocado recusado" "$(verifica "$m" "$h2")" 400
igual "HMAC forjado com outra chave recusado" "$(verifica "$alterada" "$forjado")" 400
igual "sem HMAC" "$(cli "$COD --data-urlencode 'mensagem=$m' $URL/verificar")" 400

echo "-- $falhas falha(s)"
[ "$falhas" -eq 0 ]

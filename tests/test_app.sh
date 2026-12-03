#!/bin/sh
# testes da aplicação (Módulo 3): autenticação, hash Argon2id, HEAD e integridade com HMAC
# precisa do lab no ar; confere o cenário atual
. scripts/comum.sh
COD="$CURL -o /dev/null -w '%{http_code}'"
echo "-- cenário: $cenario ($URL)"

echo "-- senhas"
checa "senha não está em texto claro no app.py" sh -c "! $DC exec -T app grep -q SenhaSecreta123 /app/app.py"
checa "hash da senha é Argon2id" $DC exec -T app grep -qF '"alice": "$argon2id$' /app/app.py

echo "-- login"
r=$(cli "rm -f /tmp/t; $CURL -o /dev/null -D - -c /tmp/t -d '$LOGIN' $URL/login")
case "$r" in "HTTP/1.1 303"*"Location: /area-protegida"*) ok "senha certa -> 303 para /area-protegida" ;; *) falha "login: '$r'" ;; esac
case "$r" in *"Set-Cookie: sessao="*HttpOnly*) ok "cookie sessao com HttpOnly" ;; *) falha "cookie sem HttpOnly" ;; esac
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
hmac_sha256() { printf '%s' "$1" | openssl dgst -sha256 -hmac "$2" | sed 's/^.*= //'; }
igual "HMAC é HMAC-SHA256 com a HMAC_CHAVE" "$h" "$(hmac_sha256 "$m" "$($DC exec -T app printenv HMAC_CHAVE | tr -d '\r')")"

verifica() { cli "$COD --data-urlencode 'mensagem=$1' --data-urlencode 'hmac=$2' $URL/verificar"; }
alterada=$(echo "$m" | sed 's/valor=100\.00/valor=900.00/')
case "$h" in *a) h2="${h%?}b" ;; *) h2="${h%?}a" ;; esac
igual "mensagem original aceita" "$(verifica "$m" "$h")" 200
igual "mensagem alterada recusada" "$(verifica "$alterada" "$h")" 400
igual "HMAC com um caractere trocado recusado" "$(verifica "$m" "$h2")" 400
igual "HMAC forjado com outra chave recusado" "$(verifica "$alterada" "$(hmac_sha256 "$alterada" outra-chave)")" 400
igual "sem HMAC" "$(cli "$COD --data-urlencode 'mensagem=$m' $URL/verificar")" 400
fim

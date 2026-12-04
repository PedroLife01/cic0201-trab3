#!/bin/sh
# Módulo 3: acessos autorizados e não autorizados e integridade com HMAC (nos dois cenários)
# Cada requisição aparece com o comando curl, o que foi enviado (linha, cookie, corpo) e o que
# voltou (status, Location, Set-Cookie, corpo). A saída também vai para
# evidencias/m3-autenticacao-<cenário>.txt e o tráfego para evidencias/m3-autenticacao-<cenário>.pcap
. scripts/comum.sh
exige_lab
NOME=m3-autenticacao-$cenario
ARQ="evidencias/$NOME.txt"
# o inseguro não marca o cookie como Secure (é tudo HTTP)
[ "$cenario" = protegido ] && FLAGS="Path=/; HttpOnly; Secure" || FLAGS="Path=/; HttpOnly"

# req "corpo enviado (só para mostrar)" argumentos do curl...
# roda o curl no cliente-comum passando os argumentos direto (sem quoting duplo) e mostra envio/resposta.
# Deixa em $cod o código HTTP, em $loc o Location e em $flags os atributos do Set-Cookie.
req() {
    corpo="$1"; shift
    printf '    $ curl %s\n' "$*"
    saida=$($DC exec -T cliente-comum sh -c '
        ca="$1"; shift
        curl -s -S -v --max-time 5 --cacert "$ca" -o /tmp/b "$@" 2>&1 \
            | grep -E "^(\* SSL connection using|> (GET|POST|HEAD) |> Cookie:|< HTTP/|< [Ll]ocation:|< [Ss]et-[Cc]ookie:|curl: \()"
        [ -s /tmp/b ] && head -2 /tmp/b | sed "s/^/< corpo: /"
        rm -f /tmp/b
    ' _ "$CA" "$@" 2>/dev/null | tr -d '\r')
    printf '%s\n' "$saida" | awk -v corpo="$corpo" '
        { print "      " $0 }
        /^> (GET|POST|HEAD) / && corpo != "" { print "      > corpo: " corpo }'
    cod=$(printf '%s\n' "$saida" | sed -n 's/^< HTTP\/[0-9.]* \([0-9]*\).*/\1/p' | tail -1)
    loc=$(printf '%s\n' "$saida" | sed -n 's/^< [Ll]ocation: //p')
    flags=$(printf '%s\n' "$saida" | sed -n 's/^< [Ss]et-[Cc]ookie: sessao=[^;]*; *//p')
}

status_arq=$(mktemp)
trap 'rm -f "$status_arq"' EXIT INT TERM
{
trap limpa_captura EXIT INT TERM
inicia_captura $NOME clientes tcp port 80 or tcp port 443

echo "M3 - autenticação e integridade, cenário $cenario ($URL), $(date -Iseconds)"
echo "(os comandos rodam no cliente-comum; \"curl\" abaixo = $CURL)"

passo "senha guardada na app"
hash=$($DC exec -T app sed -n 's/.*"alice": "\([^"]*\)".*/\1/p' /app/app.py | tr -d '\r')
info "app.py: \"alice\": \"$hash\""
if ! $DC exec -T app grep -q SenhaSecreta123 /app/app.py && [ "${hash#\$argon2id\$}" != "$hash" ]; then
    deu_ok "app.py guarda só o hash Argon2id, a senha não aparece em texto claro"
else
    falhou "senha em texto claro ou hash que não é Argon2id no app.py"
fi

passo "acesso autorizado: login com a senha certa e área protegida com o cookie"
cli "rm -f /tmp/c" > /dev/null
req "$LOGIN" -c /tmp/c -d "$LOGIN" "$URL/login"
resultado "login com a senha certa" "HTTP $cod -> $loc" "HTTP 303 -> /area-protegida"
resultado "atributos do cookie de sessão" "$flags" "$FLAGS"
req "" -b /tmp/c "$URL/area-protegida"
codigo "área protegida com o cookie" "$cod" 200

passo "acessos não autorizados"
req "usuario=alice&senha=errada" -d "usuario=alice&senha=errada" "$URL/login"
codigo "senha errada" "$cod" 401
req "usuario=mallory&senha=SenhaSecreta123" -d "usuario=mallory&senha=SenhaSecreta123" "$URL/login"
codigo "usuário inexistente" "$cod" 401
req "" "$URL/area-protegida"
codigo "área protegida sem cookie" "$cod" 401
req "" -H "Cookie: sessao=00000000000000000000000000000000" "$URL/area-protegida"
codigo "área protegida com cookie forjado" "$cod" 401

passo "integridade: a app assina a mensagem com HMAC-SHA256(HMAC_CHAVE, mensagem)"
req "" -b /tmp/c "$URL/mensagem"
m=$(printf '%s\n' "$saida" | sed -n 's/^< corpo: mensagem: //p')
h=$(printf '%s\n' "$saida" | sed -n 's/^< corpo: hmac-sha256: //p')
alterada=$(printf '%s\n' "$m" | sed 's/valor=100\.00/valor=900.00/')
falso=$(hmac_sha256 "$alterada" chave-do-atacante)
echo
info "mensagem original: $m"
info "mensagem alterada: $alterada"
info "HMAC da app:       $h"
info "HMAC do atacante:  $falso   (calculado com a chave errada)"

echo
echo "    -- original com o HMAC original"
req "mensagem=$m&hmac=$h" --data-urlencode "mensagem=$m" --data-urlencode "hmac=$h" "$URL/verificar"
codigo "mensagem original com o HMAC original (aceita)" "$cod" 200
echo "    -- valor 100.00 -> 900.00, mesmo HMAC"
req "mensagem=$alterada&hmac=$h" --data-urlencode "mensagem=$alterada" --data-urlencode "hmac=$h" "$URL/verificar"
codigo "mensagem alterada com o HMAC original (rejeitada)" "$cod" 400
echo "    -- valor alterado e HMAC recalculado pelo atacante"
req "mensagem=$alterada&hmac=$falso" --data-urlencode "mensagem=$alterada" --data-urlencode "hmac=$falso" "$URL/verificar"
codigo "HMAC recalculado com a chave do atacante (rejeitada)" "$cod" 400
chave=$($DC exec -T app printenv HMAC_CHAVE | tr -d '\r')
[ "$(hmac_sha256 "$m" "$chave")" = "$h" ] && deu_ok "openssl no host com a HMAC_CHAVE dá o mesmo HMAC da app" \
                                         || falhou "openssl no host deu um HMAC diferente do da app"

passo "log do Nginx: as mesmas requisições vistas pelo servidor"
$DC logs --no-log-prefix web 2>&1 | grep -E '"(GET|POST) /(login|area-protegida|mensagem|verificar)' | tail -10 \
    | sed 's/^\([^ ]*\) \[[^]]*\] [0-9]* "\([^"]*\)" \([0-9]*\) .*/\1  \3  \2/' | sed 's/^/            /'

passo "captura do M3"
para_captura
if [ "$cenario" = protegido ]; then
    info "tudo em TLS: no Wireshark só aparecem handshake e Application Data"
else
    info "tudo em HTTP: no Wireshark, filtro urlencoded-form mostra senhas, mensagens e HMACs"
fi

if resumo M3; then echo 0 > "$status_arq"; else echo 1 > "$status_arq"; fi
echo "(salvo em $ARQ)"
} 2>&1 | tee "$ARQ"
rc=$(cat "$status_arq" 2>/dev/null)
exit "${rc:-1}"

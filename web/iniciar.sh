#!/bin/sh
# escolhe o site do Nginx conforme o CENARIO e depois roda o comando do container
# (no compose: iniciar.sh nginx -g 'daemon off;')
set -e

if [ "$CENARIO" = "protegido" ]; then
    SITE=protegido
    for f in /certs/web.lab.crt /certs/web.lab.key; do
        if [ ! -s "$f" ]; then
            echo "[web] ERRO: $f não existe. Rode 'make certs' no host." >&2
            exit 1
        fi
    done
else
    SITE=inseguro
fi

ln -sf "/etc/nginx/sites-lab/$SITE.conf" /etc/nginx/site-ativo.conf
nginx -t -q
echo "[web] cenário $SITE (sites-lab/$SITE.conf)"

exec "$@"

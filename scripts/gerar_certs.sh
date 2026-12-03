#!/bin/sh
# Módulo 2: CA do laboratório e certificado do servidor web.lab assinado por ela (ECDSA P-256)
# uso: gerar_certs.sh [-f]   (-f apaga tudo e gera uma CA nova; sem -f a CA é reaproveitada)
#
#   certs/ca/ca.key, ca.crt          CA; a chave fica só no host
#   certs/web/web.lab.key, .crt      par do servidor, montado só no container web
#   certs/publico/ca.crt             cópia do ca.crt, montada nos clientes
set -e
cd "$(dirname "$0")/../certs"
[ "$1" = -f ] && rm -rf ca web publico
mkdir -p ca web publico
umask 077
DN="/C=BR/O=CIC0201 Seguranca Computacional - Lab"
cnf=$(mktemp)
trap 'rm -f "$cnf" web/web.lab.csr' EXIT
serial() { echo "0x$(openssl rand -hex 16)"; }

cat > "$cnf" <<EOF
[ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[web]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:web.lab
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
EOF

# 1) CA raiz autoassinada
if [ ! -s ca/ca.key ] || [ ! -s ca/ca.crt ]; then
    echo "[certs] gerando a CA do laboratório"
    openssl ecparam -name prime256v1 -genkey -noout -out ca/ca.key
    openssl req -new -x509 -sha256 -days 825 -key ca/ca.key -subj "$DN/CN=CIC0201 Lab CA" \
        -set_serial "$(serial)" -config "$cnf" -extensions ca -out ca/ca.crt
fi

# 2) chave e CSR do servidor; 3) a CA assina. O nome vai no SAN, que é o campo que os
#    clientes conferem (o CN sozinho não é aceito pelos navegadores nem pelo curl atual)
echo "[certs] gerando e assinando o certificado de web.lab"
openssl ecparam -name prime256v1 -genkey -noout -out web/web.lab.key
openssl req -new -sha256 -key web/web.lab.key -subj "$DN/CN=web.lab" -out web/web.lab.csr
openssl x509 -req -sha256 -days 397 -in web/web.lab.csr -CA ca/ca.crt -CAkey ca/ca.key \
    -set_serial "$(serial)" -extfile "$cnf" -extensions web -out web/web.lab.crt

cp ca/ca.crt publico/ca.crt
chmod 644 ca/ca.crt web/web.lab.crt publico/ca.crt   # chaves ficam 600 (umask)

openssl verify -CAfile ca/ca.crt -purpose sslserver -verify_hostname web.lab web/web.lab.crt
openssl x509 -in web/web.lab.crt -noout -subject -issuer -dates -ext subjectAltName
openssl x509 -in ca/ca.crt -noout -fingerprint -sha256

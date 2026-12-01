#!/bin/sh
# Módulo 2: cria a CA do laboratório e o certificado do servidor web.lab
#
# uso: gerar_certs.sh [-f]
#   -f  apaga tudo e gera uma CA nova (os clientes passam a confiar só na nova)
#
# Saída (nada disso vai para o git):
#   certs/ca/ca.key          chave privada da CA, fica só no host
#   certs/ca/ca.crt          certificado da CA
#   certs/web/web.lab.key    chave privada do servidor, montada só no container web
#   certs/web/web.lab.crt    certificado do servidor, assinado pela CA
#   certs/publico/ca.crt     cópia do ca.crt, montada nos clientes em /certs
#
# Se a CA já existe ela é reaproveitada e só o certificado do servidor é refeito.
set -e

NOME="${NOME:-web.lab}"
DIAS_CA="${DIAS_CA:-825}"
DIAS_WEB="${DIAS_WEB:-397}"
ORG="CIC0201 Seguranca Computacional - Lab"

cd "$(dirname "$0")/.."
DIR_CA=certs/ca
DIR_WEB=certs/web
DIR_PUB=certs/publico

if ! command -v openssl > /dev/null 2>&1; then
    echo "[certs] openssl não encontrado no host" >&2
    exit 1
fi

if [ "$1" = "-f" ]; then
    echo "[certs] -f: apagando a CA e os certificados antigos"
    rm -rf "$DIR_CA" "$DIR_WEB" "$DIR_PUB"
fi

mkdir -p "$DIR_CA" "$DIR_WEB" "$DIR_PUB"
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# 1) CA raiz do laboratório (autoassinada)
if [ -s "$DIR_CA/ca.key" ] && [ -s "$DIR_CA/ca.crt" ]; then
    echo "[certs] CA existente reaproveitada ($DIR_CA/ca.crt)"
else
    echo "[certs] gerando CA do laboratório (ECDSA P-256)"
    openssl ecparam -name prime256v1 -genkey -noout -out "$DIR_CA/ca.key"
    cat > "$tmp/ca.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
x509_extensions = ext_ca

[dn]
C = BR
O = $ORG
CN = CIC0201 Lab CA

[ext_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
    openssl req -new -x509 -sha256 -days "$DIAS_CA" \
        -key "$DIR_CA/ca.key" -config "$tmp/ca.cnf" \
        -set_serial "0x$(openssl rand -hex 16)" \
        -out "$DIR_CA/ca.crt"
fi

# 2) chave e pedido de certificado (CSR) do servidor
echo "[certs] gerando chave e CSR de $NOME"
openssl ecparam -name prime256v1 -genkey -noout -out "$DIR_WEB/$NOME.key"
cat > "$tmp/web.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no

[dn]
C = BR
O = $ORG
CN = $NOME

[ext_web]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:$NOME
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
EOF
openssl req -new -sha256 -key "$DIR_WEB/$NOME.key" -config "$tmp/web.cnf" -out "$tmp/web.csr"

# 3) a CA assina o CSR. O nome vai no SAN, que é o campo que os clientes
#    conferem (o CN sozinho não é aceito pelos navegadores nem pelo curl atual)
echo "[certs] CA assinando o certificado de $NOME"
openssl x509 -req -sha256 -days "$DIAS_WEB" \
    -in "$tmp/web.csr" -CA "$DIR_CA/ca.crt" -CAkey "$DIR_CA/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" \
    -extfile "$tmp/web.cnf" -extensions ext_web \
    -out "$DIR_WEB/$NOME.crt"

cp "$DIR_CA/ca.crt" "$DIR_PUB/ca.crt"
# chaves só para o dono; certificados podem ser lidos por todos
chmod 600 "$DIR_CA/ca.key" "$DIR_WEB/$NOME.key"
chmod 644 "$DIR_CA/ca.crt" "$DIR_WEB/$NOME.crt" "$DIR_PUB/ca.crt"

# 4) conferências
openssl verify -CAfile "$DIR_CA/ca.crt" -purpose sslserver -verify_hostname "$NOME" "$DIR_WEB/$NOME.crt"
if [ "$(openssl x509 -in "$DIR_WEB/$NOME.crt" -noout -pubkey)" != \
     "$(openssl pkey -in "$DIR_WEB/$NOME.key" -pubout)" ]; then
    echo "[certs] ERRO: chave e certificado de $NOME não combinam" >&2
    exit 1
fi

echo "[certs] certificado de $NOME:"
openssl x509 -in "$DIR_WEB/$NOME.crt" -noout -subject -issuer -dates -ext subjectAltName
echo "[certs] fingerprint SHA-256 da CA:"
openssl x509 -in "$DIR_CA/ca.crt" -noout -fingerprint -sha256

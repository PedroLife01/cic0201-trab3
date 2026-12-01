FROM ubuntu:24.04
# ulogd2: grava os pacotes que o protegido.nft registra (log ... group 1)
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nftables iproute2 ulogd2 \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["sh", "/firewall/entrypoint.sh"]

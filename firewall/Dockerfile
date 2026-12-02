FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nftables iproute2 ulogd2\
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["sh", "/firewall/entrypoint.sh"]
CMD ["ulogd", "-c", "ulogd.conf", "-v"]
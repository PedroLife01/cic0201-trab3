FROM ubuntu:24.04
# python3-argon2 (argon2-cffi): hash das senhas com Argon2id
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 python3-argon2 iproute2 \
 && rm -rf /var/lib/apt/lists/*
COPY app.py /app/app.py

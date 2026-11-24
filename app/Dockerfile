FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 iproute2 \
 && rm -rf /var/lib/apt/lists/*
COPY app.py /app/app.py

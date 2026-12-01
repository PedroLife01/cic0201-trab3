COMPOSE = docker compose
DONO = -e HOST_UID=$(shell id -u) -e HOST_GID=$(shell id -g)

NOME ?= captura-$(shell date +%Y%m%d-%H%M%S)
SEG ?= 30
LADO ?= clientes
FILTRO ?=

.PHONY: help certs up down inseguro protegido captura captura-iniciar captura-parar analisar analisar-tls m1 m2 m3 bloqueios test status logs

help:
	@echo "certs, up, down, inseguro, protegido, captura, captura-iniciar, captura-parar,"
	@echo "analisar, analisar-tls, m1, m2, m3, bloqueios, test, status, logs (ver README)"

.env:
	cp .env.example .env

# CA do lab e certificado do web.lab; só gera se ainda não existir
CERT = certs/web/web.lab.crt
$(CERT):
	sh scripts/gerar_certs.sh

# refaz o certificado do servidor (reaproveita a CA); use FORCAR=1 para uma CA nova
certs:
	sh scripts/gerar_certs.sh $(if $(FORCAR),-f)
	@echo "se o lab estiver no ar, recarregue o web: docker compose restart web"

up: .env $(CERT)
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down --remove-orphans

inseguro: .env $(CERT)
	sh scripts/definir_cenario.sh inseguro
	$(COMPOSE) up -d --build

protegido: .env $(CERT)
	sh scripts/definir_cenario.sh protegido
	$(COMPOSE) up -d --build

captura:
	$(COMPOSE) exec $(DONO) captura sh /captura/capturar.sh por $(SEG) $(NOME) $(LADO) $(FILTRO)

captura-iniciar:
	$(COMPOSE) exec $(DONO) captura sh /captura/capturar.sh iniciar $(NOME) $(LADO) $(FILTRO)

captura-parar:
	$(COMPOSE) exec $(DONO) captura sh /captura/capturar.sh parar

analisar:
	$(COMPOSE) exec captura sh /captura/analisar_http.sh /evidencias/$(NOME).pcap

analisar-tls:
	$(COMPOSE) exec captura sh /captura/analisar_tls.sh /evidencias/$(NOME).pcap

m1:
	sh scripts/m1_login_http.sh

m2:
	sh scripts/m2_tls.sh

m3:
	sh scripts/m3_autenticacao.sh

# registros de bloqueio do firewall (ulogd2, só o cenário protegido registra)
bloqueios:
	$(COMPOSE) exec firewall tail -n 30 /var/log/ulogd/bloqueios.log

test:
	@falhas=0; \
	for t in tests/test_*.sh; do \
		echo "== $$t"; \
		sh $$t || falhas=$$((falhas + 1)); \
	done; \
	echo "== arquivos com falha: $$falhas"; \
	[ $$falhas -eq 0 ]

status:
	$(COMPOSE) ps
	$(COMPOSE) exec cliente-comum ip route
	$(COMPOSE) exec web ip route
	$(COMPOSE) exec firewall nft list table inet lab

logs:
	$(COMPOSE) logs -f --tail=50

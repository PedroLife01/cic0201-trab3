COMPOSE = docker compose
DONO = -e HOST_UID=$(shell id -u) -e HOST_GID=$(shell id -g)

NOME ?= captura-$(shell date +%Y%m%d-%H%M%S)
SEG ?= 30
LADO ?= clientes
FILTRO ?=

.PHONY: help up down inseguro protegido captura captura-iniciar captura-parar analisar m1 test status logs

help:
	@echo "up, down, inseguro, protegido, captura, captura-iniciar, captura-parar,"
	@echo "analisar, m1, test, status, logs (ver README)"

.env:
	cp .env.example .env

up: .env
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down --remove-orphans

inseguro: .env
	sh scripts/definir_cenario.sh inseguro
	$(COMPOSE) up -d --build

protegido: .env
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

m1:
	sh scripts/m1_login_http.sh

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

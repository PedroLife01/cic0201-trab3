COMPOSE = docker compose
CAPTURA = $(COMPOSE) exec -T captura sh /captura
CERT = certs/web/web.lab.crt
NOME ?= captura-$(shell date +%Y%m%d-%H%M%S)
SEG ?= 30
LADO ?= clientes
FILTRO ?=

.PHONY: help certs up down inseguro protegido captura captura-iniciar captura-parar analisar analisar-tls m1 m2 m3 m4 bloqueios test status logs

help:
	@echo "certs, up, down, inseguro, protegido, captura, captura-iniciar, captura-parar,"
	@echo "analisar, analisar-tls, m1, m2, m3, m4, bloqueios, test, status, logs (ver README)"

# primeira execução: .env com uma HMAC_CHAVE aleatória
.env:
	sed "s/^HMAC_CHAVE=.*/HMAC_CHAVE=$$(openssl rand -hex 32)/" .env.example > .env

# CA do lab e certificado do web.lab, só se ainda não existirem
$(CERT):
	sh scripts/gerar_certs.sh

# refaz o certificado do servidor (reaproveita a CA); FORCAR=1 gera uma CA nova
certs:
	sh scripts/gerar_certs.sh $(if $(FORCAR),-f)
	@echo "se o lab estiver no ar, recarregue o web: docker compose restart web"

up: .env $(CERT)
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down --remove-orphans

inseguro protegido: .env $(CERT)
	sed "s/^CENARIO=.*/CENARIO=$@/" .env > .env.tmp && mv .env.tmp .env
	$(COMPOSE) up -d --build

captura:
	$(CAPTURA)/capturar.sh por $(SEG) $(NOME) $(LADO) $(FILTRO)

captura-iniciar:
	$(CAPTURA)/capturar.sh iniciar $(NOME) $(LADO) $(FILTRO)

captura-parar:
	$(CAPTURA)/capturar.sh parar

analisar:
	$(CAPTURA)/analisar_http.sh $(if $(COMPLETO),-c) /evidencias/$(NOME).pcap

analisar-tls:
	$(CAPTURA)/analisar_tls.sh $(if $(COMPLETO),-c) /evidencias/$(NOME).pcap

m1:
	sh scripts/m1_login_http.sh

m2:
	sh scripts/m2_tls.sh

m3:
	sh scripts/m3_autenticacao.sh

m4:
	sh scripts/m4_firewall.sh

# registros de bloqueio do firewall (ulogd2; só o cenário protegido registra)
bloqueios:
	$(COMPOSE) exec firewall tail -n 30 /var/log/ulogd/bloqueios.log

test:
	@falhas=0; for t in tests/test_*.sh; do echo "== $$t"; sh $$t || falhas=$$((falhas + 1)); done; \
	echo "== arquivos com falha: $$falhas"; [ $$falhas -eq 0 ]

status:
	$(COMPOSE) ps
	$(COMPOSE) exec firewall nft list table inet lab
	$(COMPOSE) exec cliente-comum ip route
	$(COMPOSE) exec web ip route

logs:
	$(COMPOSE) logs -f --tail=50

COMPOSE = docker compose
CAPTURA = $(COMPOSE) exec -T captura sh /captura
CERT = certs/web/web.lab.crt
NOME ?= captura-$(shell date +%Y%m%d-%H%M%S)
SEG ?= 30
LADO ?= clientes
FILTRO ?=

.PHONY: help certs up down inseguro protegido captura captura-iniciar captura-parar analisar analisar-tls m1 m2 m3 m4 bloqueios test test-all clean status logs

help:
	@echo "Ambiente:"
	@echo "  make inseguro          sobe o lab no cenário inseguro (HTTP, firewall aberto)"
	@echo "  make protegido         sobe o lab no cenário protegido (HTTPS/TLS, firewall restritivo)"
	@echo "  make up / down         sobe no cenário atual do .env / derruba todos os containers"
	@echo "  make certs [FORCAR=1]  refaz certificado do web.lab (FORCAR=1 gera nova CA)"
	@echo "  make status / logs     mostra containers, rotas e regras / acompanha logs"
	@echo "  make bloqueios         últimos registros de bloqueio do firewall (cenário protegido)"
	@echo ""
	@echo "Demonstrações e testes:"
	@echo "  make m1                Módulo 1: login HTTP em claro e sequestro de sessão (inseguro)"
	@echo "  make m2                Módulo 2: TLS 1.3/1.2, certificado e HSTS (protegido)"
	@echo "  make m3                Módulo 3: autenticação Argon2id e integridade HMAC (ambos)"
	@echo "  make m4                Módulo 4: firewall, contadores, logs e captura dupla (ambos)"
	@echo "  make test              roda todos os tests/test_*.sh no cenário atual"
	@echo "  make test-all          valida os cenários inseguro e protegido em sequência"
	@echo ""
	@echo "Captura e limpeza:"
	@echo "  make captura           captura por SEG segundos em evidencias/NOME.pcap"
	@echo "  make captura-iniciar / captura-parar   captura manual"
	@echo "  make analisar NOME=x   resumo HTTP (COMPLETO=1 para relatório completo)"
	@echo "  make analisar-tls NOME=x               resumo TLS (COMPLETO=1 para completo)"
	@echo "  make clean             remove evidências geradas (mantém evidencias/.gitkeep)"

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

test-all:
	$(MAKE) inseguro
	$(MAKE) test
	$(MAKE) protegido
	$(MAKE) test

clean:
	find evidencias -mindepth 1 ! -name .gitkeep -delete

status:
	$(COMPOSE) ps
	$(COMPOSE) exec firewall nft list table inet lab
	$(COMPOSE) exec cliente-comum ip route
	$(COMPOSE) exec web ip route

logs:
	$(COMPOSE) logs -f --tail=50

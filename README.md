# CIC0201 — Trabalho 3: Ambiente de Rede com Políticas de Segurança

Rede corporativa experimental isolada com Docker Compose: uma sub-rede de clientes e uma de servidores interligadas exclusivamente por um firewall (`nftables`). O servidor web (`Nginx` + aplicação Python) atende por HTTP e HTTPS, enquanto um container de monitoramento (`tcpdump`/`tshark`) compartilha a pilha de rede do firewall para capturar e analisar o tráfego.

## Requisitos

- Docker 28+ (Docker Desktop 4.41+) com `docker compose`
- `make`
- `openssl` no host (gera a CA/certificado do laboratório e confere o HMAC no Módulo 3)
- No Windows, executar via WSL2
- Wireshark (opcional, para inspecionar os `.pcap` gerados em `evidencias/`)

## Mapa dos módulos

| Módulo | Foco | Cenário | Comando | Evidências geradas em `evidencias/` |
|---|---|---|---|---|
| **Módulo 1** | Comunicação HTTP insegura e sequestro de sessão | `inseguro` | `make m1` | `m1-login-http.pcap`, `m1-login-http-analise.txt` |
| **Módulo 2** | TLS 1.3/1.2, certificados, validação e HSTS | `protegido` | `make m2` | `m2-login-tls13.*`, `m2-login-tls12.*` |
| **Módulo 3** | Autenticação (Argon2id) e integridade (HMAC-SHA256) | ambos | `make m3` | `m3-autenticacao-<cenário>.txt`, `.pcap` |
| **Módulo 4** | Firewall restritivo, logs de bloqueio e captura dupla | ambos | `make m4` | `m4-conexoes-<cenário>.txt`, `m4-bloqueio-<cenário>-*` |

## Como rodar (roteiro completo)

```sh
git clone https://github.com/PedroLife01/cic0201-trab3.git
cd cic0201-trab3

# 1) Cenário inseguro (HTTP em claro, firewall aberto)
make inseguro
make test
make m1
make m3          # opcional: mostra M3 em HTTP para comparar com HTTPS
make m4          # opcional: mostra tudo passando antes da política restritiva

# 2) Cenário protegido (HTTPS/TLS, HSTS, cookie Secure, firewall drop + log)
make protegido
make test
make m2
make m3
make m4
make bloqueios   # últimas linhas do log de bloqueios do firewall

# 3) Encerrar o ambiente
make down
```

Na primeira execução, o `Makefile` cria o `.env` a partir de `.env.example` com uma `HMAC_CHAVE` aleatória (`openssl rand -hex 32`) e gera a CA local e o certificado de `web.lab` via `scripts/gerar_certs.sh`. Chaves, `.env` e arquivos em `evidencias/` ficam fora do git.

Para validar automaticamente os dois cenários em sequência:

```sh
make test-all
```

## Comandos

| Comando | Descrição |
|---|---|
| `make help` | lista resumida dos comandos disponíveis |
| `make inseguro` | sobe o ambiente com firewall aberto, só HTTP e cookie sem `Secure` |
| `make protegido` | sobe o ambiente com firewall restritivo, HTTPS/TLS com HSTS e cookie `Secure` |
| `make up` / `make down` | sobe no cenário atual do `.env` / derruba todos os containers |
| `make certs` | refaz o certificado de `web.lab` com a mesma CA (`FORCAR=1` gera uma CA nova); depois rode `docker compose restart web` |
| `make m1` | Módulo 1 (cenário `inseguro`): login HTTP capturado e sequestro de sessão |
| `make m2` | Módulo 2 (cenário `protegido`): certificado, validação, HSTS e login em TLS 1.3 e 1.2 |
| `make m3` | Módulo 3 (ambos os cenários): login autorizado/negado, hash Argon2id e verificação HMAC |
| `make m4` | Módulo 4 (ambos os cenários): conexões permitidas/bloqueadas, contadores, logs e captura dos dois lados do firewall |
| `make bloqueios` | últimas 30 linhas do log de bloqueios do firewall (`/var/log/ulogd/bloqueios.log`, cenário `protegido`) |
| `make captura` | captura tráfego no firewall por `SEG` segundos em `evidencias/NOME.pcap` |
| `make captura-iniciar` / `make captura-parar` | captura com início e fim manuais |
| `make analisar NOME=x` | resumo HTTP de `evidencias/x.pcap` (`COMPLETO=1` para relatório completo) |
| `make analisar-tls NOME=x` | resumo TLS de `evidencias/x.pcap` (`COMPLETO=1` para relatório completo) |
| `make test` | executa todos os `tests/test_*.sh` no cenário ativo |
| `make test-all` | testa `inseguro` e `protegido` em sequência |
| `make clean` | limpa evidências geradas em `evidencias/` (mantém `.gitkeep`) |
| `make status` | exibe containers ativos, regras `nftables` e tabelas de rota |
| `make logs` | acompanha os logs dos containers em tempo real |

`make m1`, `make m2` e `make m4` mostram passos numerados com um resumo `OK`/`FALHOU` no terminal e gravam os detalhes completos em `evidencias/`. Já `make m3` exibe também cada requisição e resposta `curl` no terminal além de salvar tudo em `evidencias/m3-autenticacao-<cenário>.txt`.

Exemplos de captura manual:

```sh
make captura NOME=m2-tls13 SEG=15 FILTRO="tcp port 443"
make analisar-tls NOME=m2-tls13
make captura NOME=m4-bloqueio SEG=20 LADO=servidores
```

`LADO` aceita `clientes` (padrão), `servidores` ou `any`. Enquanto a captura roda, gere tráfego em outro terminal (ex.: `docker compose exec cliente-comum curl -v http://web.lab/`).

## Topologia

```
rede_clientes 10.10.1.0/24                 rede_servidores 10.10.2.0/24

cliente-comum 10.10.1.10 --+              +-- web 10.10.2.10 (80, 443, 8080)
                           +-- firewall --+         |
cliente-admin 10.10.1.20 --+  .254  .254  +-- app 10.10.2.20 (8000)
                                 |
                              captura (network_mode: service:firewall)
```

| Container | IP | Função |
|---|---|---|
| `firewall` | `10.10.1.254` e `10.10.2.254` | roteia entre as redes, filtra com `nftables` e registra bloqueios via `ulogd2` |
| `captura` | (mesmo namespace do `firewall`) | executa `tcpdump` e `tshark`, salvando em `evidencias/` |
| `cliente-comum` | `10.10.1.10` | cliente padrão (acesso à aplicação web) |
| `cliente-admin` | `10.10.1.20` | administrador (acessa também `web.lab:8080`) |
| `web` | `10.10.2.10` (`web.lab`) | Nginx: proxy reverso para `app:8000` e painel administrativo na porta `8080` |
| `app` | `10.10.2.20` | aplicação Python: login, área protegida e assinatura/verificação HMAC |

Clientes e servidores configuram o `firewall` como rota padrão na inicialização (`x-roteado` em `docker-compose.yml`). As bridges usam `inhibit_ipv4: true`, deixando o host Docker sem IP nessas redes para impedir o contorno do firewall (validado por `tests/test_rede.sh`). O `firewall` e o `app` possuem `healthcheck` para garantir ordem correta de inicialização do `web`.

## Estrutura

```
docker-compose.yml   redes, containers, rotas e healthchecks
Makefile             automação dos cenários, demos, capturas e testes
firewall/            imagem, entrypoint, ulogd2 e regras (aberto.nft, protegido.nft)
captura/             imagem e scripts de captura e análise (HTTP e TLS)
clientes/            imagem dos clientes (curl, openssl, ping, nc)
web/                 Nginx (nginx.conf comum, inseguro.conf e protegido.conf)
app/                 aplicação Python (autenticação Argon2id e HMAC-SHA256)
certs/               CA e certificado do lab (gerados localmente, fora do git)
scripts/             geração de certificados, demos (m1..m4) e utilitários (comum.sh)
tests/               suítes de validação (rede, web, app e firewall)
evidencias/          capturas .pcap e relatórios gerados (fora do git, só .gitkeep)
```

## Rotas da aplicação e credenciais de teste

Credencial configurada em `app/app.py` (armazenada apenas como hash Argon2id):

- **Usuário:** `alice`
- **Senha:** `SenhaSecreta123`

| Serviço / Porta | Rota | Acesso | Comportamento |
|---|---|---|---|
| `web` (80 / 443) -> `app:8000` | `GET /` | público | formulário HTML de login |
| `web` (80 / 443) -> `app:8000` | `GET /saude` | público | retorna `200 ok` (usado no `healthcheck`) |
| `web` (80 / 443) -> `app:8000` | `POST /login` | público | recebe `usuario` e `senha` (form); `303` para `/area-protegida` com `Set-Cookie: sessao=...; HttpOnly` (`+ Secure` no protegido) ou `401` |
| `web` (80 / 443) -> `app:8000` | `GET /area-protegida` | autenticado | `200` com cookie de sessão válido; `401` sem sessão |
| `web` (80 / 443) -> `app:8000` | `GET /mensagem` | autenticado | devolve `mensagem` (`de=alice;para=bob;valor=100.00;emitida=...`) e `hmac-sha256` assinado com `HMAC_CHAVE`; `401` sem sessão |
| `web` (80 / 443) -> `app:8000` | `POST /verificar` | público | recebe `mensagem` e `hmac` (form); `200` se o HMAC confere (`hmac.compare_digest`), `400` se alterado ou inválido |
| `web` (`:8080`) | `GET /` e `GET /status` | admin no `protegido` | painel administrativo e `stub_status` do Nginx |

Todas as rotas `GET` da aplicação também respondem a `HEAD`.

## HTTPS e certificados (Módulo 2)

`scripts/gerar_certs.sh` cria uma CA própria do laboratório (ECDSA P-256) e um certificado para `web.lab` com SAN (`DNS:web.lab`). Cada container recebe apenas o estritamente necessário:

| Arquivo | Onde fica | Montado em |
|---|---|---|
| `certs/ca/ca.key` | apenas no host | nenhum container |
| `certs/web/web.lab.key` e `web.lab.crt` | host | `web:/certs` |
| `certs/publico/ca.crt` | host | `cliente-*:/certs` |

Diferenças entre os sites do Nginx (`web/<CENARIO>.conf`):

| Item | Inseguro (`web/inseguro.conf`) | Protegido (`web/protegido.conf`) |
|---|---|---|
| Porta 80 | aplicação em HTTP | `301` fixo para `https://web.lab$request_uri` |
| Porta 443 | fechada | TLS 1.2 (somente ECDHE+AEAD) e TLS 1.3, HSTS de 1 ano, proxy para `app` |
| Porta 8080 | administração em HTTP, aberta | administração em TLS, restrita a `10.10.1.20` (além do firewall) |
| Cabeçalho `Server` | expõe versão do Nginx | `server_tokens off` |

Exemplos manuais a partir de um cliente:

```sh
docker compose exec cliente-comum curl --cacert /certs/ca.crt https://web.lab/
docker compose exec cliente-comum curl --cacert /certs/ca.crt --tls-max 1.2 https://web.lab/
docker compose exec cliente-comum openssl s_client -brief -connect web.lab:443 -servername web.lab -CAfile /certs/ca.crt
```

Sem `--cacert` o `curl` recusa (código `60`), assim como ao usar nome ausente no SAN (`--resolve outro.lab:443:10.10.2.10 https://outro.lab/` ou `https://10.10.2.10/`).

## Autenticação e integridade (Módulo 3)

- **Senhas:** `app/app.py` guarda apenas o hash Argon2id de `alice` (`m=102400, t=2, p=8`). Usuários inexistentes passam por uma verificação contra um hash falso com os mesmos parâmetros, evitando vazamento por tempo de resposta.
- **Integridade:** `GET /mensagem` gera um `HMAC-SHA256(HMAC_CHAVE, mensagem)` e `POST /verificar` valida com `hmac.compare_digest`. `make m3` testa a mensagem intacta (`200`), a mensagem alterada de `100.00` para `900.00` (`400`), um HMAC recalculado com chave de atacante (`400`) e confere o resultado com `openssl dgst -sha256 -hmac` no host.

## Firewall no cenário protegido (Módulo 4)

`firewall/protegido.nft` usa a mesma tabela `inet lab` do `aberto.nft` (sem `flush ruleset`, preservando o DNS interno do Docker), aplica `policy drop` na chain `forward` e libera apenas:

| Origem | Destino | Porta | Motivo |
|---|---|---|---|
| `10.10.1.0/24` (clientes) | `web` (`10.10.2.10`) | `80`, `443` | aplicação (porta 80 apenas redireciona para 443) |
| `cliente-admin` (`10.10.1.20`) | `web` (`10.10.2.10`) | `8080` | administração |
| qualquer | qualquer | — | respostas de conexões já aceitas (`established,related`) |

Todas as regras possuem contadores (`counter`), e qualquer outro tráfego (`app:8000` direto, `web:22`, ICMP/ping, conexão iniciada pelo servidor ou outros destinos) é descartado e registrado via NFLOG (`group 1`, com limite de 10 pacotes/s) pelo `ulogd2` em `/var/log/ulogd/bloqueios.log`.

## Filtros úteis no Wireshark

Ao abrir os `.pcap` de `evidencias/` no Wireshark:

- **Módulo 1 (`m1-login-http.pcap`):** `http || urlencoded-form` (credenciais em claro e `Set-Cookie`/`Cookie`).
- **Módulo 2 (`m2-login-tls13.pcap` e `m2-login-tls12.pcap`):** `tls.handshake || tls.app_data` (comparar `tls.handshake.type == 11`, visível no TLS 1.2 e cifrado no TLS 1.3).
- **Módulo 4 (`m4-bloqueio-protegido-clientes.pcap` vs `-servidores.pcap`):** `tcp.port == 8080 || tcp.port == 8000 || tcp.port == 22` (tentativas visíveis no lado dos clientes e ausentes no lado dos servidores).

## Limitações conhecidas

- **Tráfego `web -> app:8000`:** ocorre em HTTP diretamente pela bridge `rede_servidores` sem passar pelo firewall; isolar o backend exigiria uma terceira sub-rede atrás do firewall (e TLS interno entre proxy e aplicação).
- **Sessões na aplicação:** mantidas apenas em memória, sem expiração nem rota de logout, e sem rate limiting em `/login` (foco didático em autenticação, cookie seguro e HMAC).
- **Escopo do firewall:** filtra a chain `forward` (tráfego entre sub-redes); a chain `input` do próprio container `firewall` não é restringida.

## Problemas comuns

- **`curl` do cliente retorna `000`:** rode `make status` e confirme que o cliente tem `default via 10.10.1.254`.
- **`web` não sobe no protegido ("certificado não encontrado"):** rode `make certs` e `make protegido` novamente.
- **`curl: (60)` no cliente:** faltou `--cacert /certs/ca.crt`, ou a CA foi recriada (`FORCAR=1`) sem reiniciar o `web`.
- **Windows:** os `.sh` devem manter fim de linha LF (já configurado no `.gitattributes`).

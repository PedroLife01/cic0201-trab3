# CIC0201 - Trabalho 3: ambiente de rede com políticas de segurança

Rede corporativa simulada com Docker: uma rede de clientes e uma de servidores, ligadas só por um firewall (nftables). O servidor web (Nginx + app em Python) responde por HTTP e HTTPS, e um container de captura (tcpdump/tshark) roda dentro do firewall para gravar o tráfego.

## Requisitos

- Docker 28 ou mais novo (Docker Desktop 4.41+) com `docker compose`
- `make`
- `openssl` no host (gera a CA e o certificado do lab)
- no Windows, rodar pelo WSL2
- Wireshark (opcional, para abrir os `.pcap`)

## Como rodar

```sh
git clone https://github.com/PedroLife01/cic0201-trab3.git
cd cic0201-trab3
make inseguro
make test
make m1
```

`make inseguro` sobe tudo no cenário inseguro, `make test` confere se a rede está certa e `make m1` faz a demonstração do Módulo 1. Para trocar de cenário, use `make protegido` (e `make m2` para a demonstração do Módulo 2). Para desligar, `make down`.

Na primeira execução o `.env` é criado a partir do `.env.example`, com uma `HMAC_CHAVE` aleatória (`openssl rand -hex 32`). A CA e o certificado do `web.lab` também são gerados na primeira execução (`scripts/gerar_certs.sh`), cada máquina tem a sua CA e nada disso vai para o git.

## Comandos

| Comando | Descrição |
|---|---|
| `make certs` | refaz o certificado do `web.lab` com a mesma CA (`FORCAR=1` gera uma CA nova); depois `docker compose restart web` |
| `make up` | sobe o lab no cenário que está no `.env` |
| `make down` | derruba tudo |
| `make inseguro` | firewall aberto, só HTTP, cookie sem `Secure` |
| `make protegido` | firewall restritivo, HTTPS com HSTS, cookie `Secure` |
| `make captura` | captura no firewall por `SEG` segundos em `evidencias/NOME.pcap` |
| `make captura-iniciar` / `make captura-parar` | captura com início e fim manuais |
| `make analisar NOME=x` | resumo do que dá pra ler em `evidencias/x.pcap` (com `COMPLETO=1`, o relatório completo com o tráfego) |
| `make analisar-tls NOME=x` | o mesmo para uma captura TLS (handshake, certificado, versão, cifra) |
| `make m1` | demonstração do Módulo 1: login por HTTP capturado e sequestro de sessão |
| `make m2` | demonstração do Módulo 2 (cenário protegido): certificado, validação, HSTS e login capturado em TLS 1.3 e 1.2 |
| `make m3` | demonstração do Módulo 3: login autorizado e não autorizado, senha em Argon2id e HMAC antes/depois de alterar a mensagem. Mostra cada curl com o que foi enviado e o que voltou (salva em `evidencias/m3-autenticacao-<cenário>.txt` e `.pcap`) |
| `make m4` | demonstração do Módulo 4: conexões permitidas/bloqueadas, contadores, registros de bloqueio e captura dos dois lados do firewall (`evidencias/m4-*-<cenário>.*`) |
| `make bloqueios` | últimos registros de bloqueio do firewall (cenário protegido) |
| `make test` | roda todos os `tests/test_*.sh` |
| `make status` | containers, rotas e regras do firewall |

As demonstrações mostram só passos numerados e uma linha OK/FALHOU por resultado, com os códigos HTTP e onde cada `.pcap` foi salvo; o tráfego em si fica nos `.pcap` (para abrir no Wireshark) e as análises completas em `evidencias/*-analise.txt`.

Exemplos de captura:

```sh
make captura NOME=m2-tls13 SEG=15 FILTRO="tcp port 443"
make analisar-tls NOME=m2-tls13
make captura NOME=m4-bloqueio SEG=20 LADO=servidores
```

`LADO` pode ser `clientes` (padrão), `servidores` ou `any`. Enquanto a captura roda, gere tráfego em outro terminal, por exemplo `docker compose exec cliente-comum curl -v http://web.lab/`.

## Topologia

```
rede_clientes 10.10.1.0/24                 rede_servidores 10.10.2.0/24

cliente-comum 10.10.1.10 --+              +-- web 10.10.2.10 (80, 443, 8080)
                           +-- firewall --+
cliente-admin 10.10.1.20 --+  .254  .254  +-- app 10.10.2.20 (8000)
```

| Container | IP | Função |
|---|---|---|
| firewall | 10.10.1.254 e 10.10.2.254 | roteia entre as redes e filtra com nftables |
| captura | (mesma rede do firewall) | tcpdump e tshark, salva em `evidencias/` |
| cliente-comum | 10.10.1.10 | usuário comum |
| cliente-admin | 10.10.1.20 | administrador, também acessa a porta 8080 |
| web | 10.10.2.10 (`web.lab`) | Nginx, faz proxy para `app:8000`; 8080 é a administração (`/status`) |
| app | 10.10.2.20 | login, área protegida e HMAC |

Os clientes e servidores colocam o firewall como rota padrão quando sobem (`entrypoint` `x-roteado` do `docker-compose.yml`). O host do Docker fica sem IP nessas redes (`inhibit_ipv4`), então não tem outro caminho entre elas. O `make test` verifica isso.

## Estrutura

```
docker-compose.yml   redes e containers
Makefile
firewall/            imagem e regras (aberto.nft, protegido.nft)
captura/             scripts de captura e análise
clientes/            imagem dos clientes
web/                 Nginx (nginx.conf comum, inseguro.conf e protegido.conf)
app/                 aplicação
certs/               CA e certificado do lab (gerados, fora do git)
scripts/             certificados, demonstrações (m1..m4) e funções comuns (comum.sh)
tests/               testes
evidencias/          capturas e saídas
docs/relatorio/      seções do relatório
```

## HTTPS e certificados

`scripts/gerar_certs.sh` cria uma CA própria do laboratório (ECDSA P-256) e um certificado para `web.lab` assinado por ela, com o nome no SAN (`DNS:web.lab`). Cada container só recebe o que precisa:

| Arquivo | Onde fica | Montado em |
|---|---|---|
| `certs/ca/ca.key` | só no host | nenhum container |
| `certs/web/web.lab.key` e `web.lab.crt` | host | `web:/certs` |
| `certs/publico/ca.crt` | host | `cliente-*:/certs` |

O compose monta `web/<CENARIO>.conf` como site do Nginx:

| | Inseguro (`web/inseguro.conf`) | Protegido (`web/protegido.conf`) |
|---|---|---|
| 80 | aplicação em HTTP | `301` para `https://web.lab/...` |
| 443 | fechada | TLS 1.2 e 1.3, HSTS de 1 ano, proxy para a app |
| 8080 | administração em HTTP, qualquer origem | administração em TLS, só `10.10.1.20` (além do firewall) |
| `Server` | com versão | sem versão |

No TLS 1.2 só são aceitas suítes ECDHE com AEAD (sigilo futuro). Para testar de um cliente:

```sh
docker compose exec cliente-comum curl --cacert /certs/ca.crt https://web.lab/
docker compose exec cliente-comum curl --cacert /certs/ca.crt --tls-max 1.2 https://web.lab/
docker compose exec cliente-comum openssl s_client -brief -connect web.lab:443 -servername web.lab -CAfile /certs/ca.crt
```

Sem `--cacert` o curl recusa (erro 60), assim como com um nome que não está no certificado (`--resolve outro.lab:443:10.10.2.10 https://outro.lab/` ou `https://10.10.2.10/`).

## Combinados do grupo

- **app:** `POST /login` recebe `usuario` e `senha` (form urlencoded). Se der certo, responde 303 com `Set-Cookie: sessao=...; HttpOnly`; se não, 401. `GET /area-protegida` responde 200 com sessão e 401 sem. A app escuta em `0.0.0.0:8000` e lê `CENARIO` e `HMAC_CHAVE` do ambiente. Toda rota GET também responde a HEAD.
- **web:** sobe com `nginx -g 'daemon off;'` com o site `web/<CENARIO>.conf` e lê `web.lab.crt` e `web.lab.key` em `/certs`. Os clientes têm só o `ca.crt` em `/certs`.
- **firewall:** o `protegido.nft` usa a mesma tabela `inet lab` do `aberto.nft`, assim um substitui o outro. Não usar `flush ruleset`. O `firewall/entrypoint.sh` carrega as regras e sobe o ulogd2.
- **testes:** cada parte coloca os seus em `tests/test_<parte>.sh`, retornando código diferente de 0 se falhar.

## Autenticação e integridade (Módulo 3)

A senha de `alice` fica no `app.py` só como hash Argon2id (`python3-argon2`), com sal e parâmetros dentro da própria string. Para um usuário que não existe a app verifica um hash qualquer mesmo assim, para o tempo de resposta não revelar quais usuários existem.

Para a integridade, a app assina mensagens com HMAC-SHA256 usando a `HMAC_CHAVE` do `.env`:

| Rota | O que faz |
|---|---|
| `GET /mensagem` | com sessão, devolve uma mensagem (`de=alice;para=bob;valor=100.00;emitida=...`) e o `hmac-sha256` dela; sem sessão, 401 |
| `POST /verificar` | recebe `mensagem` e `hmac` (form); 200 se o HMAC confere, 400 se a mensagem ou o HMAC foram alterados |

O `make m3` pega uma mensagem, verifica a original (200), troca o valor para 900.00 e verifica de novo (400), tenta um HMAC calculado com outra chave (400) e confere com `openssl dgst -hmac` no host que o valor é o HMAC-SHA256 esperado.

## Firewall no cenário protegido (Módulo 4)

O `protegido.nft` descarta tudo por padrão (`policy drop`) e só libera:

| Origem | Destino | Porta | Motivo |
|---|---|---|---|
| rede de clientes | web 10.10.2.10 | 80, 443 | aplicação (o 80 só redireciona para o 443) |
| cliente-admin 10.10.1.20 | web 10.10.2.10 | 8080 | administração |
| qualquer | qualquer | | respostas de conexões já aceitas (`established,related`) |

O resto (por exemplo `app:8000` direto, `web:22`, ping, ou um servidor abrindo conexão para um cliente) é descartado, contado e registrado com `log ... group 1` (limitado a 10 por segundo). O ulogd2 grava esses registros em `/var/log/ulogd/bloqueios.log` no firewall; `make bloqueios` mostra as últimas linhas.

O tráfego `web -> app:8000` não passa pelo firewall: os dois estão na mesma rede (10.10.2.0/24) e conversam direto pela bridge. Por isso não há regra para ele, e isolar o app do resto da rede de servidores exigiria uma sub-rede própria.

## Problemas comuns

- **curl do cliente retorna 000:** rode `make status` e veja se o cliente tem `default via 10.10.1.254`.
- **web não sobe com "host not found in upstream app:8000":** o app não estava no ar quando o Nginx subiu. Veja `docker compose logs app` e rode `make up` de novo.
- **web não sobe no protegido ("certificado não encontrado"):** rode `make certs` e `make protegido` de novo.
- **curl: (60) no cliente:** faltou `--cacert /certs/ca.crt`, ou a CA foi refeita (`FORCAR=1`) e o web não foi reiniciado.
- **Windows:** os `.sh` precisam estar com fim de linha LF. O `.gitattributes` já cuida disso.

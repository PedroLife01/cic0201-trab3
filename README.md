# CIC0201 - Trabalho 3: ambiente de rede com políticas de segurança

Rede corporativa simulada com Docker: uma rede de clientes e uma de servidores, ligadas só por um firewall (nftables). O servidor web (Nginx + app em Python) responde por HTTP e HTTPS, e um container de captura (tcpdump/tshark) roda dentro do firewall para gravar o tráfego.

## Requisitos

- Docker 28 ou mais novo (Docker Desktop 4.41+) com `docker compose`
- `make`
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

`make inseguro` sobe tudo no cenário inseguro, `make test` confere se a rede está certa e `make m1` faz a demonstração do Módulo 1. Para trocar de cenário, use `make protegido`. Para desligar, `make down`.

Na primeira execução o `.env` é criado a partir do `.env.example`. Troque a `HMAC_CHAVE` (`openssl rand -hex 32`).

## Comandos

| Comando | Descrição |
|---|---|
| `make up` | sobe o lab no cenário que está no `.env` |
| `make down` | derruba tudo |
| `make inseguro` | firewall aberto, só HTTP, cookie sem `Secure` |
| `make protegido` | firewall restritivo, HTTPS com HSTS, cookie `Secure` |
| `make captura` | captura no firewall por `SEG` segundos em `evidencias/NOME.pcap` |
| `make captura-iniciar` / `make captura-parar` | captura com início e fim manuais |
| `make analisar NOME=x` | mostra o que dá pra ler em `evidencias/x.pcap` |
| `make m1` | demonstração do Módulo 1 |
| `make test` | roda todos os `tests/test_*.sh` |
| `make status` | containers, rotas e regras do firewall |

Exemplos de captura:

```sh
make captura NOME=m2-tls13 SEG=15 FILTRO="tcp port 443"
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
| web | 10.10.2.10 (`web.lab`) | Nginx, faz proxy para `app:8000` |
| app | 10.10.2.20 | login, área protegida e HMAC |

Os clientes e servidores colocam o firewall como rota padrão quando sobem (`rede/rota.sh`). O host do Docker fica sem IP nessas redes (`inhibit_ipv4`), então não tem outro caminho entre elas. O `make test` verifica isso.

## Estrutura

```
docker-compose.yml   redes e containers
Makefile
rede/                script de rota
firewall/            imagem e regras (aberto.nft, protegido.nft)
captura/             scripts de captura e análise
clientes/            imagem dos clientes
web/                 Nginx
app/                 aplicação
certs/               CA e certificado do lab
scripts/             demonstrações
tests/               testes
evidencias/          capturas e saídas
docs/relatorio/      seções do relatório
```

## Combinados do grupo

- **app:** `POST /login` recebe `usuario` e `senha` (form urlencoded). Se der certo, responde 303 com `Set-Cookie: sessao=...; HttpOnly`; se não, 401. `GET /area-protegida` responde 200 com sessão e 401 sem. A app escuta em `0.0.0.0:8000` e lê `CENARIO` e `HMAC_CHAVE` do ambiente.
- **web:** sobe com `nginx -g 'daemon off;'` e lê os certificados em `/certs`.
- **firewall:** o `protegido.nft` usa a mesma tabela `inet lab` do `aberto.nft`, assim um substitui o outro. Não usar `flush ruleset`. Para subir o ulogd2, criar `firewall/extra.sh`.
- **testes:** cada parte coloca os seus em `tests/test_<parte>.sh`, retornando código diferente de 0 se falhar.

## Problemas comuns

- **curl do cliente retorna 000:** rode `make status` e veja se o cliente tem `default via 10.10.1.254`.
- **o firewall mostra "AVISO: protegido.nft não existe":** o `protegido.nft` ainda não foi criado, então o firewall está usando a política aberta.
- **Windows:** os `.sh` precisam estar com fim de linha LF. O `.gitattributes` já cuida disso.

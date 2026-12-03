# 2. Arquitetura do ambiente

## 2.1 Visão geral

O ambiente foi montado com containers Docker e descrito em um único `docker-compose.yml`. Optamos por containers em vez de máquinas virtuais porque cada container tem seu próprio namespace de rede (interfaces, rotas e regras de firewall separadas), o que para o experimento equivale a ter máquinas distintas, e porque o ambiente inteiro sobe com um comando em qualquer máquina com Docker.

A topologia tem duas redes, uma de clientes e uma de servidores, ligadas apenas pelo firewall:

```
rede_clientes 10.10.1.0/24                 rede_servidores 10.10.2.0/24

cliente-comum 10.10.1.10 --+              +-- web 10.10.2.10 (80, 443, 8080)
                           +-- firewall --+
cliente-admin 10.10.1.20 --+  .254  .254  +-- app 10.10.2.20 (8000)
```
Figura 1: topologia do laboratório.

| Componente | Endereço | Software | Função |
|---|---|---|---|
| cliente-comum | 10.10.1.10 | Ubuntu 24.04, curl, openssl | usuário comum |
| cliente-admin | 10.10.1.20 | Ubuntu 24.04, curl, openssl | administrador (acessa também a porta 8080) |
| firewall | 10.10.1.254 e 10.10.2.254 | nftables | gateway e filtro entre as redes |
| captura | namespace do firewall | tcpdump, tshark | monitoramento |
| web | 10.10.2.10 (web.lab) | Nginx | HTTP, HTTPS e porta de administração |
| app | 10.10.2.20 | Python 3 | login, área protegida e HMAC |

Tabela 1: componentes do ambiente.

## 2.2 Roteamento

Cada rede do Docker é uma bridge do Linux, então os containers de uma mesma rede se comunicam diretamente e, para passar de uma rede para a outra, é preciso um roteador. Esse papel ficou com o container `firewall`, que tem uma interface em cada rede e o encaminhamento IPv4 habilitado (`net.ipv4.ip_forward=1`).

Ao subir, clientes e servidores trocam a rota padrão (`ip route replace default`, no `entrypoint` do compose) para o IP do firewall na sua rede (10.10.1.254 nos clientes e 10.10.2.254 nos servidores). Assim tanto a ida quanto a volta passam pelo firewall, o que é necessário para as regras com estado do Módulo 4. O firewall não faz NAT, então o servidor e os logs veem o IP real de cada cliente.

Durante a montagem tivemos dois problemas com o próprio Docker:

1. Os pacotes do cliente não chegavam ao firewall. A partir da versão 28, o Docker cria no host uma regra na tabela `raw` do iptables que descarta pacotes destinados a um container quando eles chegam por outra bridge (`-d 10.10.2.10 ! -i <bridge dos servidores> -j DROP`). Como o pacote do cliente atravessa a bridge dos clientes até o firewall, ele era descartado antes. Resolvemos com a opção `gateway_mode_ipv4=nat-unprotected` nas redes.
2. Era possível contornar o firewall. Um cliente com permissão para mudar rotas conseguia usar o host (10.10.1.1) como roteador e chegar ao servidor direto. Com a opção `inhibit_ipv4` o host fica sem IP nas duas redes e esse caminho deixa de existir. Esse caso virou um teste automático. Como efeito colateral, as redes ficaram sem acesso à internet, o que está de acordo com o pedido de rede isolada.

| Verificação | Comando | Resultado |
|---|---|---|
| rota do cliente | `ip route` no cliente-comum | `default via 10.10.1.254` |
| rota do servidor | `ip route` no web | `default via 10.10.2.254` |
| caminho até o servidor | `traceroute -n web.lab` | 1º salto 10.10.1.254, 2º salto 10.10.2.10 |
| tráfego no firewall | `nft list table inet lab` | contadores aumentando nos dois sentidos |
| desvio pelo host | rota via 10.10.1.1 e `curl` | sem resposta |

Tabela 2: verificação de que o tráfego passa pelo firewall.

## 2.3 Cenários

O mesmo ambiente roda em dois cenários, definidos pela variável `CENARIO` do arquivo `.env` (`make inseguro` e `make protegido`):

| | Inseguro | Protegido |
|---|---|---|
| Firewall | `aberto.nft`, encaminha tudo | `protegido.nft`, forward com política drop |
| Web | HTTP na porta 80 | HTTP redireciona para HTTPS, com HSTS |
| Cookie de sessão | `HttpOnly` | `HttpOnly; Secure` |

Tabela 3: diferenças entre os cenários.

As duas políticas de firewall usam a mesma tabela do nftables (`inet lab`), então carregar uma substitui a outra. Evitamos `flush ruleset` porque ele também apaga as regras que o Docker cria dentro do container para o DNS interno.

## 2.4 Monitoramento

O container `captura` usa `network_mode: service:firewall`, ou seja, compartilha o namespace de rede do firewall e vê as mesmas interfaces. É como rodar o tcpdump no próprio gateway, mas sem instalar as ferramentas de análise na imagem do firewall. Os arquivos `.pcap` ficam na pasta `evidencias/` do host e podem ser abertos no Wireshark.

O script `captura/capturar.sh` escolhe a interface pelo IP, o que permite capturar do lado dos clientes ou do lado dos servidores e comparar o que foi enviado com o que de fato chegou (útil no Módulo 4). Usamos `tcpdump -U --immediate-mode` porque, sem isso, os últimos pacotes ficavam no buffer e se perdiam quando a captura era encerrada logo após o tráfego.

## 2.5 Reprodução

Toda a configuração está em arquivos de texto no repositório (compose, Dockerfiles, regras `.nft`, `nginx.conf` e scripts). O `Makefile` concentra as operações (`up`, `down`, `inseguro`, `protegido`, `captura`, `test`) e o `make test` roda as verificações de todos os módulos. Os passos para reproduzir estão no `README.md`.

# 3. Módulo 1: comunicação insegura

## 3.1 Procedimento

O objetivo deste módulo é mostrar o que alguém no caminho da comunicação consegue ver quando a aplicação usa HTTP sem criptografia. Usamos o próprio firewall como ponto de observação, já que todo o tráfego entre as redes passa por ele. Na prática, essa é a mesma posição de um roteador comprometido, de quem controla uma rede Wi-Fi pública ou de alguém fazendo ARP spoofing na rede local.

Com o ambiente no cenário inseguro, o script `scripts/m1_login_http.sh` (`make m1`):

1. inicia o tcpdump na interface do firewall voltada para os clientes, com filtro `tcp port 80`;
2. no cliente-comum, faz login com `curl` (`POST /login` com os campos `usuario` e `senha`) e acessa `/area-protegida` com o cookie recebido;
3. encerra a captura (`evidencias/m1-login-http.pcap`) e analisa o arquivo com o tshark;
4. no cliente-admin, usa o cookie extraído da captura para acessar a área protegida.

## 3.2 Resultados

A captura tem 20 pacotes, em duas conexões TCP de 10.10.1.10 para 10.10.2.10:80. Como nada é cifrado, o Wireshark decodifica toda a camada de aplicação. A requisição de login (pacote 4) aparece assim no Follow TCP Stream:

```
POST /login HTTP/1.1
Host: web.lab
User-Agent: Mozilla/5.0 (cliente-comum)
Accept: */*
Content-Length: 35
Content-Type: application/x-www-form-urlencoded

usuario=alice&senha=SenhaSecreta123
```
Figura 2: requisição de login capturada.

E a resposta do servidor (pacote 6):

```
HTTP/1.1 303 See Other
Server: nginx/1.24.0 (Ubuntu)
Location: /area-protegida
Set-Cookie: sessao=3e63fbf1be4471dba0240ed382deb2eb; Path=/; HttpOnly
```
Figura 3: resposta com o cookie de sessão.

| Informação | Onde aparece | Risco |
|---|---|---|
| usuário e senha | corpo do `POST /login` | roubo da credencial |
| cookie de sessão | `Set-Cookie` na resposta e `Cookie` nas requisições seguintes | sequestro de sessão |
| URLs acessadas | linha de requisição | mapeamento da aplicação |
| versão do servidor (`nginx/1.24.0`) | cabeçalho `Server` | busca por vulnerabilidades conhecidas |
| `User-Agent` e `Host` | cabeçalhos da requisição | identificação do cliente |
| conteúdo das páginas | corpo da resposta | vazamento de dados |
| IPs, portas e horários | cabeçalhos IP e TCP | metadados (continuam visíveis com TLS) |

Tabela 4: informações visíveis no tráfego HTTP.

No passo 4, o cliente-admin enviou o cookie copiado da captura e recebeu a página "Bem-vinda, alice!" sem informar a senha. Vale notar que o atributo `HttpOnly` não ajuda nesse caso, porque ele só impede que JavaScript leia o cookie no navegador e não tem efeito sobre quem lê o tráfego na rede.

## 3.3 Análise

O ataque é totalmente passivo: basta ler os pacotes, sem alterar nada. Isso compromete a confidencialidade, já que credenciais, cookie e conteúdo passam em texto claro. Também não há autenticação do servidor nem garantia de integridade, então um atacante ativo poderia se passar pelo `web.lab` ou alterar as páginas no caminho.

No Módulo 2 a mesma captura é repetida com HTTPS. Nesse caso aparecem apenas o handshake e registros cifrados, mas os metadados da última linha da Tabela 4 (IPs, portas, horários e o nome `web.lab` no SNI) continuam visíveis.

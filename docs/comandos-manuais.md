# Comandos manuais das demonstrações (M1 a M4)

Tudo roda na raiz do repositório, com o lab no ar. Cada comando foi testado no lab; o comentário `# ->` diz o resultado esperado.

Atalhos para digitar menos (valem para o terminal aberto; `-T` evita o `\r` do TTY nas variáveis do M3):

```sh
alias comum='docker compose exec -T cliente-comum'
alias admin='docker compose exec -T cliente-admin'
```

Dados da app: usuário `alice`, senha `SenhaSecreta123`. Rotas: `POST /login` (form `usuario`, `senha`) → 303 para `/area-protegida` com cookie `sessao`; `GET /area-protegida` → 200 com sessão, 401 sem; `GET /mensagem` (com sessão) → mensagem `de=alice;para=bob;valor=100.00;emitida=<hora UTC>` e `hmac-sha256: <hex>`; `POST /verificar` (form `mensagem`, `hmac`) → 200 se confere, 400 se não.

Capturas: `make captura-iniciar NOME=x FILTRO="..." [LADO=clientes|servidores]` grava em `evidencias/x.pcap` até `make captura-parar`. `make analisar NOME=x` (HTTP) e `make analisar-tls NOME=x` (TLS) mostram um resumo do pcap.

---

## M1: login por HTTP (cenário inseguro)

```sh
make inseguro

make captura-iniciar NOME=m1-manual FILTRO="tcp port 80"
comum curl -s -i -c /tmp/c -d 'usuario=alice&senha=SenhaSecreta123' http://web.lab/login
# -> HTTP/1.1 303 See Other, Location: /area-protegida, Set-Cookie: sessao=...; Path=/; HttpOnly (sem Secure)
#    e Server: nginx/1.24.0 (Ubuntu): a versão do Nginx vaza
comum curl -s -w '[HTTP %{http_code}]\n' -b /tmp/c http://web.lab/area-protegida
# -> Bem-vinda, alice! Dados internos.  [HTTP 200]
make captura-parar
# -> [captura] encerrada: evidencias/m1-manual.pcap (20 pacotes)
```

Wireshark em `evidencias/m1-manual.pcap`: filtro `urlencoded-form` mostra `usuario=alice`, `senha=SenhaSecreta123`; `http.cookie or http.set_cookie` mostra o cookie; botão direito → Follow → TCP Stream mostra a conversa inteira.

Mesmo resultado pelo terminal, se precisar:

```sh
make analisar NOME=m1-manual
# -> senha legível: SIM ... cookie de sessão legível: SIM ...
```

Sequestro de sessão: o cliente-admin usa o cookie capturado, sem saber a senha.

```sh
admin curl -s -w '[HTTP %{http_code}]\n' http://web.lab/area-protegida
# -> 401 - faça login  [HTTP 401]   (sem cookie)
docker compose exec -T captura tshark -r /evidencias/m1-manual.pcap -Y http.set_cookie -T fields -e http.set_cookie
# -> sessao=<valor>; Path=/; HttpOnly
admin curl -s -w '[HTTP %{http_code}]\n' -H 'Cookie: sessao=<valor>' http://web.lab/area-protegida
# -> Bem-vinda, alice! Dados internos.  [HTTP 200]
```

---

## M2: TLS (cenário protegido)

```sh
make protegido
```

Certificado e negociação:

```sh
comum sh -c 'openssl s_client -connect web.lab:443 -servername web.lab -CAfile /certs/ca.crt -brief </dev/null'
# -> Protocol version: TLSv1.3, Ciphersuite: TLS_AES_256_GCM_SHA384, Peer certificate: ... CN = web.lab,
#    Verification: OK, Server Temp Key: X25519
comum sh -c 'openssl s_client -connect web.lab:443 -servername web.lab </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName'
# -> subject=... CN = web.lab, issuer=... CN = CIC0201 Lab CA, notBefore/notAfter, DNS:web.lab
```

Validação pelo curl (código de saída 60 = certificado recusado):

```sh
comum curl -s -o /dev/null -w '%{http_code}\n' --cacert /certs/ca.crt https://web.lab/
# -> 200
comum curl -sS -o /dev/null https://web.lab/; echo "saída: $?"
# -> curl: (60) SSL certificate problem: unable to get local issuer certificate / saída: 60
comum curl -sS -o /dev/null --cacert /certs/ca.crt --resolve outro.lab:443:10.10.2.10 https://outro.lab/; echo "saída: $?"
# -> curl: (60) SSL: no alternative certificate subject name matches target host name 'outro.lab' / saída: 60
comum curl -sS -o /dev/null --cacert /certs/ca.crt https://10.10.2.10/; echo "saída: $?"
# -> curl: (60) ... matches target host name '10.10.2.10' / saída: 60
```

Redirecionamento e HSTS:

```sh
comum curl -s -I http://web.lab/area-protegida
# -> HTTP/1.1 301 Moved Permanently, Location: https://web.lab/area-protegida, Server: nginx (sem versão)
comum curl -s -I --cacert /certs/ca.crt https://web.lab/
# -> HTTP/1.1 200 OK, Strict-Transport-Security: max-age=31536000; includeSubDomains
comum sh -c 'rm -f /tmp/hsts; curl -s -o /dev/null --hsts /tmp/hsts --cacert /certs/ca.crt https://web.lab/; curl -s -o /dev/null --hsts /tmp/hsts --cacert /certs/ca.crt -w "%{url_effective} porta %{remote_port}\n" http://web.lab/'
# -> https://web.lab/ porta 443   (com o HSTS guardado, o http:// nem passa pela porta 80)
```

Login capturado em TLS 1.3 e TLS 1.2:

```sh
make captura-iniciar NOME=m2-manual-tls13 FILTRO="tcp port 443"
comum curl -s --tlsv1.3 --cacert /certs/ca.crt -o /dev/null -w '%{http_code}\n' -c /tmp/c -d 'usuario=alice&senha=SenhaSecreta123' https://web.lab/login
# -> 303
comum curl -s --tlsv1.3 --cacert /certs/ca.crt -b /tmp/c https://web.lab/area-protegida
# -> Bem-vinda, alice! Dados internos.
make captura-parar

make captura-iniciar NOME=m2-manual-tls12 FILTRO="tcp port 443"
comum curl -s --tlsv1.2 --tls-max 1.2 --cacert /certs/ca.crt -o /dev/null -w '%{http_code}\n' -c /tmp/c -d 'usuario=alice&senha=SenhaSecreta123' https://web.lab/login
# -> 303
make captura-parar

comum grep sessao /tmp/c
# -> #HttpOnly_web.lab  FALSE  /  TRUE  0  sessao  <valor>   (4ª coluna TRUE = cookie Secure)
make analisar-tls NOME=m2-manual-tls13
# -> TLS 1.3, TLS_AES_256_GCM_SHA384, x25519; SNI web.lab em claro; certificado em claro: NÃO; senha/cookie legível: NÃO
make analisar-tls NOME=m2-manual-tls12
# -> TLS 1.2, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, x25519; certificado em claro: SIM; senha/cookie legível: NÃO
```

Wireshark: `tls.handshake.type == 1` (Client Hello, SNI em claro), `tls.handshake.type == 2` (Server Hello: versão e cifra), `tls.handshake.type == 11` (Certificate: aparece só no 1.2), `tls.app_data` (conteúdo cifrado). Follow → TCP Stream mostra só bytes ilegíveis.

---

## M3: autenticação e integridade (cenário protegido)

No inseguro funciona igual trocando `https://web.lab` por `http://web.lab` e tirando o `--cacert /certs/ca.crt` (o cookie vem sem `Secure`).

Senha guardada:

```sh
docker compose exec -T app grep -n '"alice"' /app/app.py
# -> "alice": "$argon2id$v=19$m=102400,t=2,p=8$<sal>$<hash>"
docker compose exec -T app grep -c SenhaSecreta123 /app/app.py
# -> 0   (a senha não aparece em texto claro)
```

Acesso autorizado e não autorizado:

```sh
comum curl -s -i --cacert /certs/ca.crt -c /tmp/c -d 'usuario=alice&senha=SenhaSecreta123' https://web.lab/login
# -> HTTP/1.1 303 See Other, Location: /area-protegida, Set-Cookie: sessao=...; Path=/; HttpOnly; Secure
comum curl -s -w '[HTTP %{http_code}]\n' --cacert /certs/ca.crt -b /tmp/c https://web.lab/area-protegida
# -> Bem-vinda, alice! Dados internos.  [HTTP 200]
comum curl -s -w '[HTTP %{http_code}]\n' --cacert /certs/ca.crt -d 'usuario=alice&senha=errada' https://web.lab/login
# -> 401 - usuário ou senha inválidos  [HTTP 401]
comum curl -s -w '[HTTP %{http_code}]\n' --cacert /certs/ca.crt -d 'usuario=mallory&senha=SenhaSecreta123' https://web.lab/login
# -> 401 - usuário ou senha inválidos  [HTTP 401]
comum curl -s -w '[HTTP %{http_code}]\n' --cacert /certs/ca.crt https://web.lab/area-protegida
# -> 401 - faça login  [HTTP 401]   (sem cookie)
comum curl -s -w '[HTTP %{http_code}]\n' --cacert /certs/ca.crt -H 'Cookie: sessao=00000000000000000000000000000000' https://web.lab/area-protegida
# -> 401 - faça login  [HTTP 401]   (cookie forjado)
```

Integridade com HMAC-SHA256 (precisa do login acima, cookie em `/tmp/c`):

```sh
comum curl -s --cacert /certs/ca.crt -b /tmp/c https://web.lab/mensagem
# -> mensagem: de=alice;para=bob;valor=100.00;emitida=2026-12-03T05:29:40Z
#    hmac-sha256: 0b4b4b78...
```

Guardar a mensagem e o HMAC em variáveis do host:

```sh
R=$(comum curl -s --cacert /certs/ca.crt -b /tmp/c https://web.lab/mensagem)
MSG=$(echo "$R" | sed -n 's/^mensagem: //p'); H=$(echo "$R" | sed -n 's/^hmac-sha256: //p')
ALT=$(echo "$MSG" | sed 's/valor=100.00/valor=900.00/')
echo "$MSG"; echo "$ALT"; echo "$H"
```

```sh
# original + HMAC original
comum curl -s -w '[HTTP %{http_code}]\n' --cacert /certs/ca.crt --data-urlencode "mensagem=$MSG" --data-urlencode "hmac=$H" https://web.lab/verificar
# -> HMAC válido: mensagem íntegra  [HTTP 200]

# valor trocado para 900.00, mesmo HMAC
comum curl -s -w '[HTTP %{http_code}]\n' --cacert /certs/ca.crt --data-urlencode "mensagem=$ALT" --data-urlencode "hmac=$H" https://web.lab/verificar
# -> HMAC inválido: mensagem alterada ou HMAC incorreto  [HTTP 400]

# atacante recalcula o HMAC com uma chave que não é a da app
FALSO=$(printf '%s' "$ALT" | openssl dgst -sha256 -hmac chave-do-atacante | sed 's/^.*= //')
comum curl -s -w '[HTTP %{http_code}]\n' --cacert /certs/ca.crt --data-urlencode "mensagem=$ALT" --data-urlencode "hmac=$FALSO" https://web.lab/verificar
# -> HMAC inválido ...  [HTTP 400]

# conferência no host com a chave verdadeira (do .env)
printf '%s' "$MSG" | openssl dgst -sha256 -hmac "$(sed -n 's/^HMAC_CHAVE=//p' .env)"; echo "$H"
# -> SHA2-256(stdin)= <mesmo valor de $H>
```

---

## M4: firewall (rodar nos dois cenários e comparar)

Regras e política:

```sh
docker compose exec -T firewall nft list table inet lab
# -> protegido: policy drop; aceita clientes -> web:80,443 e só 10.10.1.20 -> web:8080
#    inseguro:  policy accept, só contadores
```

Conexões (`nc -zv -w 3`: `succeeded!` = permitido, `timed out` = bloqueado pelo firewall, `refused` = passou mas nada escuta):

| comando | inseguro | protegido |
|---|---|---|
| `comum curl -s -o /dev/null -w '%{http_code}\n' http://web.lab/` | 200 | 301 |
| `comum nc -zv -w 3 web.lab 443` | refused (443 fechada) | succeeded |
| `admin nc -zv -w 3 web.lab 8080` | succeeded | succeeded |
| `admin curl -s http://web.lab:8080/` (inseguro) ou `admin curl -s --cacert /certs/ca.crt https://web.lab:8080/` (protegido) | painel de administracao (web.lab:8080) | painel de administracao (web.lab:8080) |
| `comum nc -zv -w 3 web.lab 8080` | succeeded | timed out |
| `comum curl -s -m 3 http://app:8000/saude; echo "saída: $?"` | ok, saída 0 | saída 28 (timeout) |
| `admin nc -zv -w 3 app 8000` | succeeded | timed out |
| `comum nc -zv -w 3 web.lab 22` | refused | timed out |
| `comum ping -c 2 -W 1 web.lab` | 2 received | 0 received, 100% packet loss |

Servidor tentando abrir conexão para um cliente:

```sh
docker compose exec -d cliente-comum timeout 8 nc -l 9000
docker compose exec -T web timeout 3 bash -c '> /dev/tcp/10.10.1.10/9000'; echo "saída: $?"
# -> inseguro: saída 0 (conectou); protegido: saída 124 (timeout, bloqueado)
```

Contadores e registros de bloqueio:

```sh
docker compose exec -T firewall nft list chain inet lab forward | grep counter
# -> protegido: counter packets N ... log prefix "lab BLOQUEIO cliente->servidor:" (e servidor->cliente)
make bloqueios
# -> protegido: linhas "lab BLOQUEIO cliente->servidor: ... SRC=10.10.1.10 DST=10.10.2.20 ... DPT=8000 SYN"
#    inseguro: vazio
```

Captura dos dois lados do firewall (o pacote sai do cliente, mas no protegido não chega aos servidores):

```sh
make captura-iniciar NOME=m4-manual-clientes LADO=clientes FILTRO="tcp port 8000"
make captura-iniciar NOME=m4-manual-servidores LADO=servidores FILTRO="tcp port 8000"
comum nc -zv -w 3 app 8000
make captura-parar
# -> protegido: m4-manual-clientes.pcap (3 pacotes), m4-manual-servidores.pcap (0 pacotes)
#    inseguro: os dois lados com pacotes (SYN, SYN-ACK, ACK...)
```

Wireshark: abrir os dois pcaps lado a lado; no lado dos clientes aparecem os SYN repetidos (retransmissões sem resposta), no lado dos servidores nada.

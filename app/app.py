# aplicação do laboratório: login, área protegida (M3) e integridade por HMAC (M3)
#
# rotas (GET também aceita HEAD):
#   GET  /                 formulário de login
#   GET  /saude            "ok"
#   POST /login            usuario e senha (form); 303 para /area-protegida com cookie, ou 401
#   GET  /area-protegida   200 com sessão, 401 sem
#   GET  /mensagem         (com sessão) mensagem emitida para o usuário e o HMAC-SHA256 dela
#   POST /verificar        mensagem e hmac (form); 200 se o HMAC confere, 400 se não
import datetime
import hashlib
import hmac
import os
import secrets
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError

# senhas guardadas só como hash Argon2id (sal aleatório e parâmetros dentro da própria string).
# Para gerar outro: python3 -c "from argon2 import PasswordHasher; print(PasswordHasher().hash('senha'))"
USUARIOS = {
    "alice": "$argon2id$v=19$m=102400,t=2,p=8$xy8IPLvQ9rWecQyMmfayqA$l0fQjy9zmqB+Q+ncPWuLOQ",
}
hasher = PasswordHasher()
# usado quando o usuário não existe, para a resposta levar o mesmo tempo
# e não dar para descobrir quais usuários existem pelo tempo de resposta
HASH_FALSO = hasher.hash(secrets.token_hex(16))

CHAVE_HMAC = os.environ.get("HMAC_CHAVE", "").encode()
cookie_secure = os.environ.get("CENARIO") == "protegido"
sessoes = {}

PAGINA_LOGIN = """<!doctype html>
<html><body>
<h1>Intranet do laboratório</h1>
<form method="post" action="/login">
  Usuário <input name="usuario">
  Senha <input name="senha" type="password">
  <button>Entrar</button>
</form>
</body></html>"""


def senha_confere(usuario, senha):
    hash_guardado = USUARIOS.get(usuario)
    try:
        hasher.verify(hash_guardado or HASH_FALSO, senha)
    except (VerificationError, InvalidHash):
        return False
    return hash_guardado is not None


def calcular_hmac(mensagem):
    return hmac.new(CHAVE_HMAC, mensagem.encode(), hashlib.sha256).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def responder(self, codigo, corpo, cabecalhos=None, tipo="text/html; charset=utf-8"):
        dados = corpo.encode()
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(dados)))
        for nome, valor in (cabecalhos or {}).items():
            self.send_header(nome, valor)
        self.end_headers()
        # HEAD: mesmos cabeçalhos do GET, sem o corpo
        if self.command != "HEAD":
            self.wfile.write(dados)

    def texto(self, codigo, corpo, cabecalhos=None):
        self.responder(codigo, corpo, cabecalhos, "text/plain; charset=utf-8")

    def usuario_logado(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        if "sessao" not in cookie:
            return None
        return sessoes.get(cookie["sessao"].value)

    def ler_formulario(self):
        try:
            tamanho = int(self.headers.get("Content-Length", 0))
        except ValueError:
            tamanho = 0
        corpo = self.rfile.read(min(max(tamanho, 0), 64 * 1024))
        campos = parse_qs(corpo.decode(errors="replace"))
        return {nome: valores[0] for nome, valores in campos.items()}

    def do_GET(self):
        caminho = urlsplit(self.path).path
        if caminho == "/":
            self.responder(200, PAGINA_LOGIN)
        elif caminho == "/saude":
            self.texto(200, "ok\n")
        elif caminho == "/area-protegida":
            usuario = self.usuario_logado()
            if usuario:
                self.responder(200, f"<h1>Bem-vinda, {usuario}!</h1><p>Dados internos.</p>")
            else:
                self.responder(401, "<h1>401 - faça login</h1>")
        elif caminho == "/mensagem":
            self.emitir_mensagem()
        else:
            self.responder(404, "<h1>404</h1>")

    do_HEAD = do_GET

    def do_POST(self):
        caminho = urlsplit(self.path).path
        if caminho == "/login":
            self.login()
        elif caminho == "/verificar":
            self.verificar()
        else:
            self.responder(404, "<h1>404</h1>")

    def login(self):
        campos = self.ler_formulario()
        usuario = campos.get("usuario", "")
        if not senha_confere(usuario, campos.get("senha", "")):
            self.responder(401, "<h1>401 - usuário ou senha inválidos</h1>")
            return

        token = secrets.token_hex(16)
        sessoes[token] = usuario
        cookie = f"sessao={token}; Path=/; HttpOnly"
        if cookie_secure:
            cookie += "; Secure"
        self.responder(303, "", {"Location": "/area-protegida", "Set-Cookie": cookie})

    # mensagem "protegida": a app emite e assina com HMAC-SHA256(HMAC_CHAVE, mensagem).
    # Quem não tem a chave não consegue gerar o HMAC de uma mensagem alterada.
    def emitir_mensagem(self):
        usuario = self.usuario_logado()
        if not usuario:
            self.texto(401, "401 - faça login\n")
            return
        agora = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        mensagem = f"de={usuario};para=bob;valor=100.00;emitida={agora}"
        assinatura = calcular_hmac(mensagem)
        self.texto(200, f"mensagem: {mensagem}\nhmac-sha256: {assinatura}\n", {"X-HMAC-SHA256": assinatura})

    def verificar(self):
        campos = self.ler_formulario()
        mensagem = campos.get("mensagem", "")
        recebido = campos.get("hmac", "").strip().lower()
        if not mensagem or not recebido:
            self.texto(400, "informe mensagem e hmac\n")
            return
        esperado = calcular_hmac(mensagem)
        # comparação em tempo constante, para não vazar quantos caracteres conferem
        if hmac.compare_digest(esperado, recebido):
            self.texto(200, "HMAC válido: mensagem íntegra\n")
        else:
            self.texto(400, "HMAC inválido: mensagem alterada ou HMAC incorreto\n")


if __name__ == "__main__":
    if not CHAVE_HMAC:
        raise SystemExit("[app] HMAC_CHAVE não definida")
    if CHAVE_HMAC.startswith(b"troque"):
        print("[app] AVISO: HMAC_CHAVE ainda é a do exemplo; gere uma com 'openssl rand -hex 32'")
    print(f"[app] porta 8000, cookie Secure={cookie_secure}")
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()

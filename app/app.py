# aplicação do laboratório (M3): login, área protegida e integridade por HMAC
#   GET  /                 formulário de login
#   GET  /saude            "ok"
#   POST /login            usuario e senha (form): 303 para /area-protegida com cookie, ou 401
#   GET  /area-protegida   200 com sessão, 401 sem
#   GET  /mensagem         (com sessão) uma mensagem e o HMAC-SHA256 dela
#   POST /verificar        mensagem e hmac (form): 200 se o HMAC confere, 400 se não
# toda rota GET também responde a HEAD
import hashlib
import hmac
import os
import secrets
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError

# senhas só como hash Argon2id (sal e parâmetros ficam na própria string). Para gerar outro:
# python3 -c "from argon2 import PasswordHasher; print(PasswordHasher(time_cost=2, memory_cost=102400, parallelism=8).hash('senha'))"
USUARIOS = {
    "alice": "$argon2id$v=19$m=102400,t=2,p=8$xy8IPLvQ9rWecQyMmfayqA$l0fQjy9zmqB+Q+ncPWuLOQ",
}
# mesmos parâmetros do hash guardado, para que usuário inexistente leve o mesmo tempo de verificação
hasher = PasswordHasher(time_cost=2, memory_cost=102400, parallelism=8)
HASH_FALSO = hasher.hash(secrets.token_hex(16))

CHAVE_HMAC = os.environ["HMAC_CHAVE"].encode()
SECURE = "; Secure" if os.environ.get("CENARIO") == "protegido" else ""
sessoes = {}

PAGINA_LOGIN = """<!doctype html>
<h1>Intranet do laboratório</h1>
<form method="post" action="/login">
  Usuário <input name="usuario"> Senha <input name="senha" type="password"> <button>Entrar</button>
</form>"""


def senha_confere(usuario, senha):
    guardado = USUARIOS.get(usuario)
    try:
        hasher.verify(guardado or HASH_FALSO, senha)
        return guardado is not None
    except (VerificationError, InvalidHash):
        return False


def calcular_hmac(mensagem):
    return hmac.new(CHAVE_HMAC, mensagem.encode(), hashlib.sha256).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def responder(self, codigo, corpo, cabecalhos={}, tipo="text/plain"):
        dados = corpo.encode()
        self.send_response(codigo)
        self.send_header("Content-Type", tipo + "; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        for nome, valor in cabecalhos.items():
            self.send_header(nome, valor)
        self.end_headers()
        if self.command != "HEAD":  # HEAD: mesmos cabeçalhos, sem corpo
            self.wfile.write(dados)

    def usuario_logado(self):
        try:
            sessao = SimpleCookie(self.headers.get("Cookie", "")).get("sessao")
        except CookieError:
            return None
        return sessao and sessoes.get(sessao.value)

    def formulario(self):
        tamanho = self.headers.get("Content-Length", "0")
        corpo = self.rfile.read(min(int(tamanho), 65536) if tamanho.isdigit() else 0)
        return {k: v[0] for k, v in parse_qs(corpo.decode(errors="replace")).items()}

    def do_GET(self):
        caminho = urlsplit(self.path).path
        usuario = self.usuario_logado()
        if caminho == "/":
            self.responder(200, PAGINA_LOGIN, tipo="text/html")
        elif caminho == "/saude":
            self.responder(200, "ok\n")
        elif caminho in ("/area-protegida", "/mensagem") and not usuario:
            self.responder(401, "401 - faça login\n")
        elif caminho == "/area-protegida":
            self.responder(200, f"Bem-vinda, {usuario}! Dados internos.\n")
        elif caminho == "/mensagem":
            agora = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            mensagem = f"de={usuario};para=bob;valor=100.00;emitida={agora}"
            self.responder(200, f"mensagem: {mensagem}\nhmac-sha256: {calcular_hmac(mensagem)}\n")
        else:
            self.responder(404, "404\n")

    do_HEAD = do_GET

    def do_POST(self):
        caminho = urlsplit(self.path).path
        campos = self.formulario()
        if caminho == "/login":
            usuario = campos.get("usuario", "")
            if not senha_confere(usuario, campos.get("senha", "")):
                self.responder(401, "401 - usuário ou senha inválidos\n")
                return
            token = secrets.token_hex(16)
            sessoes[token] = usuario
            cookie = f"sessao={token}; Path=/; HttpOnly{SECURE}"
            self.responder(303, "", {"Location": "/area-protegida", "Set-Cookie": cookie})
        elif caminho == "/verificar":
            # HMAC-SHA256(HMAC_CHAVE, mensagem): sem a chave não dá para gerar o HMAC de uma
            # mensagem alterada. compare_digest compara em tempo constante.
            mensagem = campos.get("mensagem", "")
            recebido = campos.get("hmac", "").strip().lower()
            if mensagem and hmac.compare_digest(calcular_hmac(mensagem).encode(), recebido.encode()):
                self.responder(200, "HMAC válido: mensagem íntegra\n")
            else:
                self.responder(400, "HMAC inválido: mensagem alterada ou HMAC incorreto\n")
        else:
            self.responder(404, "404\n")


if __name__ == "__main__":
    print(f"[app] porta 8000, cookie Secure={bool(SECURE)}")
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()

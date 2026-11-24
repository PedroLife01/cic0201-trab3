# versão provisória, só pra ter um login pra capturar no M1
import os
import secrets
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

USUARIOS = {"alice": "SenhaSecreta123"}
sessoes = {}
cookie_secure = os.environ.get("CENARIO") == "protegido"

PAGINA_LOGIN = """<!doctype html>
<html><body>
<h1>Intranet do laboratório</h1>
<form method="post" action="/login">
  Usuário <input name="usuario">
  Senha <input name="senha" type="password">
  <button>Entrar</button>
</form>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def responder(self, codigo, corpo, cabecalhos=None):
        dados = corpo.encode()
        self.send_response(codigo)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        for nome, valor in (cabecalhos or {}).items():
            self.send_header(nome, valor)
        self.end_headers()
        self.wfile.write(dados)

    def usuario_logado(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        if "sessao" not in cookie:
            return None
        return sessoes.get(cookie["sessao"].value)

    def do_GET(self):
        if self.path == "/":
            self.responder(200, PAGINA_LOGIN)
        elif self.path == "/saude":
            self.responder(200, "ok")
        elif self.path == "/area-protegida":
            usuario = self.usuario_logado()
            if usuario:
                self.responder(200, f"<h1>Bem-vinda, {usuario}!</h1><p>Dados internos.</p>")
            else:
                self.responder(401, "<h1>401 - faça login</h1>")
        else:
            self.responder(404, "<h1>404</h1>")

    def do_POST(self):
        if self.path != "/login":
            self.responder(404, "<h1>404</h1>")
            return

        tamanho = int(self.headers.get("Content-Length", 0))
        campos = parse_qs(self.rfile.read(tamanho).decode())
        usuario = campos.get("usuario", [""])[0]
        senha = campos.get("senha", [""])[0]

        if USUARIOS.get(usuario) != senha:
            self.responder(401, "<h1>401 - usuário ou senha inválidos</h1>")
            return

        token = secrets.token_hex(16)
        sessoes[token] = usuario
        cookie = f"sessao={token}; Path=/; HttpOnly"
        if cookie_secure:
            cookie += "; Secure"
        self.responder(303, "", {"Location": "/area-protegida", "Set-Cookie": cookie})


if __name__ == "__main__":
    print(f"[app] porta 8000, cookie Secure={cookie_secure}")
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()

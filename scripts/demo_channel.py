"""Demonstração manual do canal (src/common/channel.py) por HTTP real, sem dependências extra.

Arranca um "Coordinator" de brincadeira em 127.0.0.1 (http.server da biblioteca padrão),
envia-lhe um pedido de inscrição assinado com uma parte secreta e depois tenta vários
ataques. Mostra o que passa na rede, o que o servidor decide e o que o cliente aceita.

Correr a partir da raiz do projeto:

    .venv/bin/python scripts/demo_channel.py

Os certificados aqui são autoassinados e verificados por chave fixa (pin), só para a
demonstração; nos serviços reais vêm da CA e são verificados com a cadeia e a CRL.
"""

from __future__ import annotations

import copy
import datetime
import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from src.common import channel as ch
from src.common.crypto import generate_rsa_keypair


def self_signed(key, name: str) -> x509.Certificate:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)))
    return builder.sign(key, None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256())


# --- Chaves de cada lado ---

member_key = ed25519.Ed25519PrivateKey.generate()            # sk_login do membro
member_cert = self_signed(member_key, "membro-demo")
other_key = ed25519.Ed25519PrivateKey.generate()             # outro membro (atacante)
other_cert = self_signed(other_key, "atacante")

coord_sign_key = ec.generate_private_key(ec.SECP256R1())     # chave do certificado de serviço
coord_cert = self_signed(coord_sign_key, "coordinator")
coord_transport_sk, coord_transport_pk = generate_rsa_keypair()  # chave de transporte

KNOWN_MEMBERS = {member_cert.fingerprint(hashes.SHA256()): "membro-demo",
                 other_cert.fingerprint(hashes.SHA256()): "atacante"}
VALID_CODE = b"CODIGO-123"


def check_member(cert: x509.Certificate) -> str:
    """Substitui verify_member_certificate na demonstração."""
    name = KNOWN_MEMBERS.get(cert.fingerprint(hashes.SHA256()))
    if name is None:
        raise ch.ChannelAuthError("Certificado desconhecido.")
    return name


# --- Servidor ("Coordinator") ---

guard = ch.NonceGuard()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # sem registo de pedidos (como o --no-access-log)
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            request = json.loads(body)
            verified = ch.verify_signed_request(
                request, audience="coordinator", method="POST", path=self.path,
                guard=guard, check_certificate=check_member)
        except (ValueError, ch.ChannelError) as exc:
            self._send(ch.unsigned_error(400, str(exc)))
            print(f"   [servidor] recusado (400): {exc}")
            return
        except ch.ChannelAuthError as exc:
            self._send(ch.unsigned_error(403, str(exc)))
            print(f"   [servidor] recusado (403): {exc}")
            return
        try:
            code = ch.open_part(coord_transport_sk, ch.LABEL_ENROLL,
                                verified.params.get("code", ""), verified.context)
            ok = code == VALID_CODE
            status, params = (200, {"member_id": "m-7f3a"}) if ok else (403, {"error": "código inválido"})
        except ch.ChannelAuthError as exc:
            status, params = 403, {"error": str(exc)}
            code = None
        print(f"   [servidor] pedido de {verified.peer!r}, código decifrado={code!r} → {status}")
        self._send(ch.build_signed_response(verified.context, status, params,
                                            private_key=coord_sign_key, certificate=coord_cert))

    def _send(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)  # o estado real vai dentro da mensagem assinada
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
URL = f"http://127.0.0.1:{server.server_address[1]}"
threading.Thread(target=server.serve_forever, daemon=True).start()


# --- Cliente (membro) ---

def post(path: str, request: dict) -> dict:
    req = urllib.request.Request(URL + path, data=json.dumps(request).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read())


def make_request(code: bytes, key=member_key, cert=member_cert, path="/enroll"):
    ctx = ch.RequestContext.new("coordinator", "POST", path)
    params = {"code": ch.seal_part(coord_transport_pk, ch.LABEL_ENROLL, code, ctx)}
    return ctx, ch.build_signed_request(ctx, params, private_key=key, certificate=cert)


pin = ch.pin_public_key(coord_sign_key.public_key(), "coordinator")  # chave do kit


def check_response(ctx, response):
    try:
        v = ch.verify_signed_response(response, ctx, check_certificate=pin)
        print(f"   [cliente] resposta aceite: estado {v.status}, {v.params}")
    except ch.ChannelAuthError as exc:
        print(f"   [cliente] resposta RECUSADA: {exc}  (conteúdo: {response.get('error', '')!r})")


def title(text):
    print(f"\n=== {text} ===")


# 1. Caso normal
title("1. Inscrição normal")
ctx, request = make_request(VALID_CODE)
print("   [rede] o que passa no fio (código cifrado, não aparece em claro):")
print("   " + json.dumps(request)[:300] + "...")
captured_ctx, captured = ctx, copy.deepcopy(request)
check_response(ctx, post("/enroll", request))

# 2. Repetição do pedido capturado
title("2. Atacante repete o pedido capturado")
check_response(captured_ctx, post("/enroll", captured))

# 3. Alteração de um parâmetro sem refazer a assinatura
title("3. Atacante altera um parâmetro")
ctx, request = make_request(VALID_CODE)
request["params"]["extra"] = "injetado"
check_response(ctx, post("/enroll", request))

# 4. Pedido enviado para outro caminho
title("4. Pedido assinado para /enroll enviado para /batch")
ctx, request = make_request(VALID_CODE)
check_response(ctx, post("/batch", request))

# 5. Outro membro copia a parte secreta para o seu próprio pedido (assinatura válida)
title("5. Outro membro copia o código cifrado para um pedido seu")
ctx, request = make_request(VALID_CODE)
ctx2 = ch.RequestContext.new("coordinator", "POST", "/enroll")
stolen = ch.build_signed_request(ctx2, {"code": request["params"]["code"]},
                                 private_key=other_key, certificate=other_cert)
check_response(ctx2, post("/enroll", stolen))

# 6. Código errado (pedido válido, o servidor diz que não)
title("6. Código de inscrição errado")
ctx, request = make_request(b"CODIGO-ERRADO")
check_response(ctx, post("/enroll", request))

# 7. Resposta adulterada no caminho de volta
title("7. Atacante troca o member_id na resposta")
ctx, request = make_request(VALID_CODE)
response = post("/enroll", request)
response["params"]["member_id"] = "m-atacante"
check_response(ctx, response)

# 8. Resposta antiga usada para outro pedido
title("8. Atacante devolve uma resposta antiga a um pedido novo")
ctx_old, request = make_request(VALID_CODE)
old_response = post("/enroll", request)
ctx_new, _ = make_request(VALID_CODE)
check_response(ctx_new, old_response)

server.shutdown()
print("\nFim.")

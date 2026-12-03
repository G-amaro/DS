"""Protocolo da CA local: mensagens JSON num socket Unix e pedidos assinados.

Sem TLS (indicação do professor): a CA e as entidades que lhe falam correm na mesma
máquina e o socket Unix não sai do kernel. Nada do que passa aqui é secreto (CSRs,
certificados e CRL são públicos), por isso só é preciso autenticar quem pede, e isso
faz-se com uma assinatura feita com a chave do certificado de serviço de quem pede.

Mensagem (uma em cada sentido por ligação):

    4 bytes, big-endian, com o comprimento  ||  objeto JSON em UTF-8 (até MAX_MESSAGE)

Pedido:

    {"op": "...", "params": {"nome": "texto", ...}, "auth": {...}}   # "auth" só se for assinado

    auth = {"certificate": PEM do certificado de serviço,
            "timestamp": segundos Unix (inteiro),
            "nonce": 32 carateres hex (16 bytes de `secrets`),
            "signature": base64}

Bytes assinados (separação de domínio e prefixos de comprimento, como no `crypto.py`):

    FED-CAREQ-v1 || lp(op) || lp(timestamp) || lp(nonce) || lp(n.º de params)
                 || para cada parâmetro, por ordem do nome: lp(nome) || lp(valor)

Resposta: {"status": código ao estilo HTTP, ...campos...} ou {"status": ..., "error": "..."}.

Chaves aceites para assinar pedidos: ECDSA P-256 (SHA-256), ECDSA P-384 (SHA-384) e Ed25519,
as mesmas dos certificados de serviço que geramos (`generate_csr` usa P-256). Chaves RSA de
serviço não assinam pedidos à CA (só a TSA tem RSA, e a TSA nunca faz pedidos assinados).
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
import socket
import struct
import time
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

DOMAIN = b"FED-CAREQ-v1"
MAX_MESSAGE = 32 * 1024       # um pedido nosso tem < 8 KB
MAX_CERT_LEN = 8192
NONCE_BYTES = 16
_NONCE_RE = re.compile(r"[0-9a-f]{32}")
_HEADER = struct.Struct(">I")


class ProtocolError(Exception):
    """Mensagem ou pedido mal formado (resposta 400)."""


class AuthError(Exception):
    """Assinatura do pedido ausente, inválida ou feita com uma chave não suportada (403)."""


# --- Bytes assinados ---

def _lp(data: bytes) -> bytes:
    return _HEADER.pack(len(data)) + data


def signed_bytes(op: str, params: dict[str, str], timestamp: int, nonce: str) -> bytes:
    """Bytes que o pedido assina. Os prefixos de comprimento tornam a codificação injetiva."""
    out = [DOMAIN, _lp(op.encode()), _lp(str(timestamp).encode()), _lp(nonce.encode()),
           _HEADER.pack(len(params))]
    for name in sorted(params):
        out += [_lp(name.encode()), _lp(params[name].encode())]
    return b"".join(out)


def _sign(private_key, data: bytes) -> bytes:
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        return private_key.sign(data)
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        return private_key.sign(data, ec.ECDSA(_ec_hash(private_key.curve)))
    raise AuthError("Só chaves ECDSA P-256/P-384 ou Ed25519 assinam pedidos à CA.")


def _ec_hash(curve: ec.EllipticCurve) -> hashes.HashAlgorithm:
    if isinstance(curve, ec.SECP256R1):
        return hashes.SHA256()
    if isinstance(curve, ec.SECP384R1):
        return hashes.SHA384()
    raise AuthError("Curva ECDSA não suportada (só P-256 e P-384).")


def _verify(public_key, signature: bytes, data: bytes) -> None:
    try:
        if isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(signature, data)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, data, ec.ECDSA(_ec_hash(public_key.curve)))
        else:
            raise AuthError("Só chaves ECDSA P-256/P-384 ou Ed25519 assinam pedidos à CA.")
    except InvalidSignature as exc:
        raise AuthError("Assinatura do pedido inválida.") from exc


# --- Pedidos ---

def build_request(op: str, params: Optional[dict[str, str]] = None, *,
                  private_key=None, certificate: Optional[x509.Certificate] = None,
                  now: Optional[float] = None) -> dict:
    """Constrói um pedido; se `private_key` e `certificate` forem dados, assina-o."""
    params = dict(params or {})
    request = {"op": op, "params": params}
    if private_key is None and certificate is None:
        return request
    if private_key is None or certificate is None:
        raise ValueError("Para assinar são precisos a chave privada e o certificado.")
    timestamp = int(time.time() if now is None else now)
    nonce = secrets.token_hex(NONCE_BYTES)
    signature = _sign(private_key, signed_bytes(op, params, timestamp, nonce))
    request["auth"] = {
        "certificate": certificate.public_bytes(Encoding.PEM).decode("ascii"),
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    return request


def parse_request(request: object) -> tuple[str, dict[str, str], Optional[dict]]:
    """Valida a forma do pedido e devolve (op, params, auth). Não verifica a assinatura."""
    if not isinstance(request, dict) or not set(request) <= {"op", "params", "auth"}:
        raise ProtocolError("O pedido tem de ser um objeto com 'op', 'params' e, opcionalmente, 'auth'.")
    op, params, auth = request.get("op"), request.get("params", {}), request.get("auth")
    if not isinstance(op, str) or not op:
        raise ProtocolError("Campo 'op' em falta ou inválido.")
    if not isinstance(params, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in params.items()):
        raise ProtocolError("'params' tem de ser um objeto de texto para texto.")
    if auth is not None:
        if not isinstance(auth, dict) or set(auth) != {"certificate", "timestamp", "nonce", "signature"}:
            raise ProtocolError("'auth' tem de ter certificate, timestamp, nonce e signature.")
        if not isinstance(auth["timestamp"], int) or isinstance(auth["timestamp"], bool) \
                or auth["timestamp"] < 0:
            raise ProtocolError("'timestamp' tem de ser um inteiro não negativo.")
        if not isinstance(auth["nonce"], str) or not _NONCE_RE.fullmatch(auth["nonce"]):
            raise ProtocolError("'nonce' tem de ter 32 carateres hexadecimais minúsculos.")
        if not all(isinstance(auth[k], str) for k in ("certificate", "signature")):
            raise ProtocolError("'certificate' e 'signature' têm de ser texto.")
    return op, params, auth


def verify_request(op: str, params: dict[str, str], auth: dict) -> x509.Certificate:
    """Verifica a assinatura com a chave do certificado enviado e devolve o certificado.

    Só prova que quem pede tem a chave desse certificado. Quem chama tem ainda de validar
    o certificado (cadeia, tipo, revogação) e a frescura (hora e nonce).
    """
    pem = auth["certificate"]
    if len(pem) > MAX_CERT_LEN:
        raise ProtocolError("Certificado demasiado grande.")
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ProtocolError(f"Certificado ilegível: {exc}") from exc
    try:
        signature = base64.b64decode(auth["signature"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProtocolError("Assinatura não está em base64.") from exc
    _verify(cert.public_key(), signature, signed_bytes(op, params, auth["timestamp"], auth["nonce"]))
    return cert


# --- Mensagens no socket ---

def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ProtocolError(f"Campo repetido: {key!r}.")
        out[key] = value
    return out


def encode_message(obj: dict) -> bytes:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_MESSAGE:
        raise ProtocolError("Mensagem demasiado grande.")
    return _HEADER.pack(len(body)) + body


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks, got = [], 0
    while got < n:
        chunk = sock.recv(min(n - got, 65536))
        if not chunk:
            raise ProtocolError("Ligação fechada a meio da mensagem.")
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def read_message(sock: socket.socket) -> dict:
    """Lê uma mensagem; recusa comprimento 0, acima de MAX_MESSAGE, JSON inválido ou campos repetidos."""
    (length,) = _HEADER.unpack(_recv_exact(sock, _HEADER.size))
    if not 0 < length <= MAX_MESSAGE:
        raise ProtocolError("Comprimento de mensagem inválido.")
    body = _recv_exact(sock, length)
    try:
        obj = json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError) as exc:  # json.JSONDecodeError é ValueError
        raise ProtocolError("JSON inválido.") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("A mensagem tem de ser um objeto JSON.")
    return obj


def write_message(sock: socket.socket, obj: dict) -> None:
    sock.sendall(encode_message(obj))


def call(socket_path, request: dict, timeout: float = 10.0) -> dict:
    """Envia um pedido à CA e devolve a resposta (cliente mínimo; usado pelas entidades)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(socket_path))
        write_message(sock, request)
        return read_message(sock)


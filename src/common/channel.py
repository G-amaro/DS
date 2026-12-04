"""Canal comum entre as entidades: pedidos HTTP assinados, respostas assinadas e partes secretas.

Sem TLS (dispensado pelo professor): a proteção é por mensagem. Este módulo não faz rede;
trata só das mensagens JSON que o cliente envia no corpo de um POST e que o servidor
(FastAPI) devolve. Quem chama trata do HTTP.

Usado nos canais Membro ↔ Coordinator (inscrição, lotes), Membro → Arbiter (disputas),
Arbiter ↔ Coordinator (cofre exterior, identidade) e Coordinator → Gateway (`K_adm`).
O canal Membro → Gateway não o usa: aí o membro não se identifica (envelope + Tor).

Pedido (corpo JSON de um POST):

    {"params": {"nome": "texto", ...},
     "auth": {"certificate": PEM do certificado de quem pede,
              "timestamp": segundos Unix (inteiro),
              "nonce": 32 carateres hex (16 bytes de `secrets`),
              "signature": base64}}

    Bytes assinados (separação de domínio e prefixos de comprimento):
    FED-REQ-v1 || lp(audience) || lp(método) || lp(caminho) || lp(timestamp) || lp(nonce)
               || u32(n.º de params) || por ordem do nome: lp(nome) || lp(valor)

    `audience` é o nome do serviço a quem o pedido se destina ("coordinator", "arbiter",
    "gateway"). Com o método e o caminho, impede que um pedido capturado seja repetido
    noutro serviço ou noutra operação (cada serviço só guarda os nonces que viu).

Resposta (corpo JSON):

    {"status": código ao estilo HTTP, "params": {...},
     "auth": {"certificate": PEM do certificado de quem responde,
              "timestamp": segundos Unix, "signature": base64}}

    Bytes assinados:
    FED-RESP-v1 || lp(audience) || lp(método) || lp(caminho) || lp(nonce do pedido)
                || lp(status) || lp(timestamp) || u32(n.º de params) || pares como acima

    A resposta fica ligada ao pedido pelo nonce: não pode ser trocada pela resposta de
    outro pedido nem repetida mais tarde. Sem TLS, é isto que garante ao cliente que o
    `member_id`, as credenciais ou um erro vêm mesmo do serviço.

Partes secretas (código de inscrição, `pk_E`, credenciais, `K_c` e provas, `member_id`,
`K_adm`): `seal_part` cifra com `hybrid_encrypt` para a chave RSA de transporte de quem
recebe (ou para a `sk_enc` do membro, nas credenciais), com um label OAEP por uso e com
dados associados que ligam o criptograma a este pedido:

    AAD = FED-PART-v1 || lp(label) || lp(audience) || lp(método) || lp(caminho) || lp(nonce)

Uma parte cifrada não decifra noutro uso (label), noutro serviço, noutra operação nem
noutro pedido (nonce), mesmo que a assinatura fosse refeita por outro membro.

Chaves aceites para assinar: Ed25519 (`sk_login` dos membros; chaves de serviço) e ECDSA
P-256/P-384 (chaves dos certificados de serviço). RSA não assina pedidos nem respostas.

Este módulo só prova que quem assina tem a chave do certificado enviado. A validação do
certificado (cadeia até à raiz, tipo, nome, revogação) é feita por uma função que quem
chama passa (`check_certificate`), para o canal não depender da CA. Ex.: no Coordinator,
`verify_member_certificate` + CRL; no membro, `pin_public_key` com a chave do kit.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import re
import secrets
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from src.common.crypto import hybrid_decrypt, hybrid_encrypt

# --- Constantes ---

DOMAIN_REQUEST = b"FED-REQ-v1"
DOMAIN_RESPONSE = b"FED-RESP-v1"
DOMAIN_PART = b"FED-PART-v1"      # prefixo dos dados associados das partes secretas

# Labels do RSA-OAEP, um por uso (nunca reutilizar um label noutro uso).
LABEL_ENROLL = b"FED-ENROLL-v1"   # membro → Coordinator: código de uso único
LABEL_BATCH = b"FED-BATCH-v1"     # membro → Coordinator: pk_E das próximas épocas
LABEL_CREDS = b"FED-CREDS-v1"     # Coordinator → membro: credenciais (para a sk_enc)
LABEL_DISPUTE = b"FED-DISPUTE-v1" # membro → Arbiter: K_c e provas
LABEL_REVEAL = b"FED-REVEAL-v1"   # Arbiter → Coordinator: member_id revelado
LABEL_KADM_GW = b"FED-KADM-GW-v1" # Coordinator → Gateway: K_adm
PART_LABELS = frozenset({LABEL_ENROLL, LABEL_BATCH, LABEL_CREDS,
                         LABEL_DISPUTE, LABEL_REVEAL, LABEL_KADM_GW})

MAX_SKEW = 60                     # segundos de diferença aceites na hora
NONCE_BYTES = 16
MAX_CERT_LEN = 8192
MAX_PARAMS = 64
MAX_PARAM_LEN = 256 * 1024        # um lote de 6 credenciais com cofre fica muito abaixo
MAX_SEEN_NONCES = 100_000         # limite de memória da guarda contra repetição
MAX_NAME_LEN = 128

_NONCE_RE = re.compile(r"[0-9a-f]{32}")
_NAME_RE = re.compile(r"[A-Za-z0-9._/-]{1,128}")
_U32 = struct.Struct(">I")


class ChannelError(Exception):
    """Mensagem mal formada (resposta 400)."""


class ChannelAuthError(Exception):
    """Assinatura, hora, nonce ou certificado inválidos (resposta 403 / resposta recusada)."""


# --- Codificação ---

def _lp(data: bytes) -> bytes:
    return _U32.pack(len(data)) + data


def _encode_params(params: dict[str, str]) -> bytes:
    out = [_U32.pack(len(params))]
    for name in sorted(params):
        out += [_lp(name.encode("utf-8")), _lp(params[name].encode("utf-8"))]
    return b"".join(out)


def b64e(data: bytes) -> str:
    """Bytes → texto base64 (os valores de `params` são sempre texto)."""
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    """Texto base64 → bytes; ChannelError se não for base64 válido."""
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ChannelError("Valor não está em base64.") from exc


# --- Contexto de um pedido ---

@dataclass(frozen=True)
class RequestContext:
    """O que identifica um pedido: destino, operação, hora e nonce.

    O cliente cria-o antes de cifrar as partes secretas (o nonce entra nos dados
    associados) e de assinar; o servidor obtém-no de `verify_signed_request`.
    """

    audience: str
    method: str
    path: str
    timestamp: int
    nonce: str

    @classmethod
    def new(cls, audience: str, method: str, path: str,
            now: Optional[float] = None) -> "RequestContext":
        ctx = cls(audience, method.upper(), path,
                  int(time.time() if now is None else now), secrets.token_hex(NONCE_BYTES))
        ctx._check()
        return ctx

    def _check(self) -> None:
        for value in (self.audience, self.path):
            if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
                raise ChannelError("audience/caminho inválido.")
        if self.method not in ("GET", "POST"):
            raise ChannelError("Método não suportado.")
        if not _NONCE_RE.fullmatch(self.nonce):
            raise ChannelError("Nonce inválido.")

    def _header(self) -> bytes:
        return b"".join(_lp(v.encode("utf-8")) for v in (self.audience, self.method, self.path))


def request_signed_bytes(ctx: RequestContext, params: dict[str, str]) -> bytes:
    return b"".join([DOMAIN_REQUEST, ctx._header(), _lp(str(ctx.timestamp).encode()),
                     _lp(ctx.nonce.encode()), _encode_params(params)])


def response_signed_bytes(ctx: RequestContext, status: int, timestamp: int,
                          params: dict[str, str]) -> bytes:
    return b"".join([DOMAIN_RESPONSE, ctx._header(), _lp(ctx.nonce.encode()),
                     _lp(str(status).encode()), _lp(str(timestamp).encode()),
                     _encode_params(params)])


# --- Assinaturas (Ed25519, ECDSA P-256/P-384) ---

def _ec_hash(curve: ec.EllipticCurve) -> hashes.HashAlgorithm:
    if isinstance(curve, ec.SECP256R1):
        return hashes.SHA256()
    if isinstance(curve, ec.SECP384R1):
        return hashes.SHA384()
    raise ChannelAuthError("Curva ECDSA não suportada (só P-256 e P-384).")


def _sign(private_key, data: bytes) -> bytes:
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        return private_key.sign(data)
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        return private_key.sign(data, ec.ECDSA(_ec_hash(private_key.curve)))
    raise ChannelAuthError("Só chaves Ed25519 ou ECDSA P-256/P-384 assinam no canal.")


def _verify(public_key, signature: bytes, data: bytes) -> None:
    try:
        if isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(signature, data)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, data, ec.ECDSA(_ec_hash(public_key.curve)))
        else:
            raise ChannelAuthError("Só chaves Ed25519 ou ECDSA P-256/P-384 assinam no canal.")
    except InvalidSignature as exc:
        raise ChannelAuthError("Assinatura inválida.") from exc


def _check_key_matches(private_key, certificate: x509.Certificate) -> None:
    """Recusa assinar com uma chave que não é a do certificado enviado (erro de configuração)."""
    mine = private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    theirs = certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if not hmac.compare_digest(mine, theirs):
        raise ValueError("A chave privada não corresponde ao certificado.")


def _load_certificate(pem: object) -> x509.Certificate:
    if not isinstance(pem, str) or len(pem) > MAX_CERT_LEN:
        raise ChannelError("Certificado em falta ou demasiado grande.")
    try:
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ChannelError("Certificado ilegível.") from exc


def _check_params(params: object) -> dict[str, str]:
    if not isinstance(params, dict) or len(params) > MAX_PARAMS:
        raise ChannelError("'params' tem de ser um objeto de texto para texto.")
    for name, value in params.items():
        if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME_LEN \
                or not isinstance(value, str) or len(value) > MAX_PARAM_LEN:
            raise ChannelError("'params' tem de ser um objeto de texto para texto.")
    return params


def _check_timestamp(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ChannelError("'timestamp' tem de ser um inteiro não negativo.")
    return value


# --- Guarda contra repetição ---

class NonceGuard:
    """Recusa pedidos fora da janela de hora ou com um nonce já visto nessa janela.

    Um nonce só é guardado enquanto a hora do pedido estiver dentro da janela; depois disso
    o pedido já seria recusado pela hora. Com mais de MAX_SEEN_NONCES nonces na janela,
    recusa pedidos novos (falha fechada) em vez de crescer sem limite.
    Os nonces ficam em memória: depois de um reinício, um pedido capturado pode ser
    repetido até MAX_SKEW segundos (limitação conhecida, igual à da CA).
    """

    def __init__(self, max_skew: int = MAX_SKEW, max_entries: int = MAX_SEEN_NONCES):
        self.max_skew = max_skew
        self.max_entries = max_entries
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def check(self, timestamp: int, nonce: str, now: Optional[float] = None) -> None:
        now = int(time.time() if now is None else now)
        if abs(now - timestamp) > self.max_skew:
            raise ChannelAuthError("Hora do pedido fora da janela aceite.")
        with self._lock:
            for old, ts in list(self._seen.items()):
                if now - ts > self.max_skew:
                    del self._seen[old]
            if nonce in self._seen:
                raise ChannelAuthError("Pedido repetido (nonce já visto).")
            if len(self._seen) >= self.max_entries:
                raise ChannelAuthError("Demasiados pedidos na janela; tente mais tarde.")
            self._seen[nonce] = timestamp


# --- Pedidos ---

def build_signed_request(ctx: RequestContext, params: dict[str, str], *,
                         private_key, certificate: x509.Certificate) -> dict:
    """Assina um pedido (cliente). As partes secretas já devem estar em `params` (`seal_part`)."""
    ctx._check()
    params = _check_params(dict(params))
    _check_key_matches(private_key, certificate)
    signature = _sign(private_key, request_signed_bytes(ctx, params))
    return {
        "params": params,
        "auth": {
            "certificate": certificate.public_bytes(Encoding.PEM).decode("ascii"),
            "timestamp": ctx.timestamp,
            "nonce": ctx.nonce,
            "signature": b64e(signature),
        },
    }


@dataclass(frozen=True)
class VerifiedRequest:
    """Pedido já verificado: contexto, parâmetros, certificado e o nome que o certificado deu."""

    context: RequestContext
    params: dict[str, str]
    certificate: x509.Certificate
    peer: str


def verify_signed_request(request: object, *, audience: str, method: str, path: str,
                          guard: NonceGuard,
                          check_certificate: Callable[[x509.Certificate], str],
                          now: Optional[float] = None) -> VerifiedRequest:
    """Verifica um pedido (servidor), por esta ordem:

    1. forma da mensagem (campos, tipos, tamanhos);
    2. assinatura com a chave do certificado enviado, sobre o destino, o método e o caminho
       que o servidor sabe serem os seus (não os que o cliente diz);
    3. hora (±MAX_SKEW) e nonce não repetido (`guard`), só depois da assinatura, para que
       pedidos forjados não gastem nonces;
    4. certificado, com `check_certificate` (cadeia, tipo, revogação), que devolve o nome
       do par (ex.: o `member_id`) ou lança uma exceção.
    """
    if not isinstance(request, dict) or set(request) != {"params", "auth"}:
        raise ChannelError("O pedido tem de ter exatamente 'params' e 'auth'.")
    params = _check_params(request["params"])
    auth = request["auth"]
    if not isinstance(auth, dict) or set(auth) != {"certificate", "timestamp", "nonce", "signature"}:
        raise ChannelError("'auth' tem de ter certificate, timestamp, nonce e signature.")
    timestamp = _check_timestamp(auth["timestamp"])
    nonce = auth["nonce"]
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise ChannelError("'nonce' tem de ter 32 carateres hexadecimais minúsculos.")
    if not isinstance(auth["signature"], str):
        raise ChannelError("'signature' tem de ser texto.")
    ctx = RequestContext(audience, method.upper(), path, timestamp, nonce)
    ctx._check()
    certificate = _load_certificate(auth["certificate"])

    _verify(certificate.public_key(), b64d(auth["signature"]), request_signed_bytes(ctx, params))
    guard.check(timestamp, nonce, now)
    try:
        peer = check_certificate(certificate)
    except ChannelAuthError:
        raise
    except Exception as exc:  # noqa: BLE001 - CAError, CRL, etc.: tudo é recusa
        raise ChannelAuthError(f"Certificado recusado: {exc}") from exc
    if not isinstance(peer, str) or not peer:
        raise ChannelAuthError("Certificado recusado.")
    return VerifiedRequest(ctx, params, certificate, peer)


# --- Respostas ---

def build_signed_response(ctx: RequestContext, status: int, params: Optional[dict[str, str]] = None,
                          *, private_key, certificate: x509.Certificate,
                          now: Optional[float] = None) -> dict:
    """Assina a resposta a um pedido verificado (servidor), incluindo respostas de erro.

    Um pedido que nem chegou a ter contexto (mal formado) recebe uma resposta sem
    assinatura, que o cliente recusa como qualquer outra resposta não assinada.
    """
    if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
        raise ValueError("Código de estado inválido.")
    params = _check_params(dict(params or {}))
    _check_key_matches(private_key, certificate)
    timestamp = int(time.time() if now is None else now)
    signature = _sign(private_key, response_signed_bytes(ctx, status, timestamp, params))
    return {
        "status": status,
        "params": params,
        "auth": {
            "certificate": certificate.public_bytes(Encoding.PEM).decode("ascii"),
            "timestamp": timestamp,
            "signature": b64e(signature),
        },
    }


def unsigned_error(status: int, message: str) -> dict:
    """Erro para pedidos sem contexto válido (ex.: JSON mal formado). O cliente não confia nele."""
    return {"status": status, "error": message}


@dataclass(frozen=True)
class VerifiedResponse:
    status: int
    params: dict[str, str]
    certificate: x509.Certificate
    peer: str


def verify_signed_response(response: object, ctx: RequestContext, *,
                           check_certificate: Callable[[x509.Certificate], str],
                           max_skew: int = MAX_SKEW,
                           now: Optional[float] = None) -> VerifiedResponse:
    """Verifica a resposta (cliente) ao pedido `ctx`: forma, assinatura, hora e certificado.

    Não é precisa guarda de nonces: a assinatura cobre o nonce do pedido, que é novo, por
    isso uma resposta antiga ou de outro pedido não verifica. O código de estado também é
    assinado, por isso um erro forjado (ex.: 403 falso) é recusado.
    """
    if not isinstance(response, dict) or set(response) != {"status", "params", "auth"}:
        raise ChannelAuthError("Resposta sem assinatura ou mal formada.")
    status = response["status"]
    if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
        raise ChannelAuthError("Código de estado inválido.")
    try:
        params = _check_params(response["params"])
    except ChannelError as exc:
        raise ChannelAuthError(str(exc)) from exc
    auth = response["auth"]
    if not isinstance(auth, dict) or set(auth) != {"certificate", "timestamp", "signature"} \
            or not isinstance(auth["signature"], str):
        raise ChannelAuthError("'auth' da resposta mal formado.")
    try:
        timestamp = _check_timestamp(auth["timestamp"])
        certificate = _load_certificate(auth["certificate"])
        signature = b64d(auth["signature"])
    except ChannelError as exc:
        raise ChannelAuthError(str(exc)) from exc

    _verify(certificate.public_key(), signature,
            response_signed_bytes(ctx, status, timestamp, params))
    current = int(time.time() if now is None else now)
    if abs(current - timestamp) > max_skew:
        raise ChannelAuthError("Hora da resposta fora da janela aceite.")
    try:
        peer = check_certificate(certificate)
    except ChannelAuthError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ChannelAuthError(f"Certificado da resposta recusado: {exc}") from exc
    if not isinstance(peer, str) or not peer:
        raise ChannelAuthError("Certificado da resposta recusado.")
    return VerifiedResponse(status, params, certificate, peer)


def pin_public_key(expected_public_key, name: str) -> Callable[[x509.Certificate], str]:
    """`check_certificate` que só aceita um certificado com esta chave pública (ex.: a do kit).

    Serve ao membro, que recebe no kit as chaves públicas do Coordinator e do Arbiter. A
    comparação é sobre o SubjectPublicKeyInfo em DER, em tempo constante.
    """
    expected = expected_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)

    def check(certificate: x509.Certificate) -> str:
        got = certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        if not hmac.compare_digest(got, expected):
            raise ChannelAuthError("Chave pública diferente da esperada.")
        return name

    return check


# --- Partes secretas (cifra híbrida para a chave de transporte de quem recebe) ---

def part_associated_data(label: bytes, ctx: RequestContext) -> bytes:
    """Dados associados do AES-GCM de uma parte secreta: uso + destino + operação + nonce."""
    return b"".join([DOMAIN_PART, _lp(label), ctx._header(), _lp(ctx.nonce.encode())])


def _check_label(label: bytes) -> None:
    if label not in PART_LABELS:
        raise ValueError("Label de parte secreta desconhecido (usar um LABEL_* deste módulo).")


def seal_part(recipient_public_key: rsa.RSAPublicKey, label: bytes, plaintext: bytes,
              ctx: RequestContext) -> str:
    """Cifra uma parte secreta para `recipient_public_key` e devolve-a em base64 (para `params`)."""
    _check_label(label)
    ctx._check()
    return b64e(hybrid_encrypt(recipient_public_key, plaintext, label=label,
                               associated_data=part_associated_data(label, ctx)))


def open_part(recipient_private_key: rsa.RSAPrivateKey, label: bytes, sealed: str,
              ctx: RequestContext) -> bytes:
    """Decifra uma parte secreta. ChannelAuthError se a chave, o uso ou o pedido não baterem."""
    _check_label(label)
    if not isinstance(sealed, str):
        raise ChannelError("Parte secreta tem de ser texto base64.")
    try:
        return hybrid_decrypt(recipient_private_key, b64d(sealed), label=label,
                              associated_data=part_associated_data(label, ctx))
    except ValueError as exc:
        raise ChannelAuthError("Parte secreta inválida (chave, uso ou pedido errados).") from exc

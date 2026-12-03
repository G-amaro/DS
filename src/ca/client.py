"""Cliente da CA (passo 6): usado pelos serviços na 1.ª execução e pelo Coordinator.

- `obtain_service_certificate`: cada serviço (coordinator, arbiter, gateway, tsa) obtém o seu
  certificado por TOFU e guarda-o na sua pasta. Nas execuções seguintes só o carrega.
- `CAClient`: pedidos assinados com a chave do certificado de serviço. Na prática só o
  Coordinator os usa: certificados de login de membros, revogações e CRL.

Os membros nunca falam com a CA: recebem o certificado de login através do Coordinator.

A raiz (`root.cert.pem`) tem de já estar na pasta do serviço, copiada fora de banda e com a
impressão digital conferida. O cliente nunca a pede à CA: se a fosse buscar, quem se fizesse
passar pela CA entregava a sua própria raiz. Tudo o que a CA devolve é verificado contra essa
raiz antes de ser guardado ou usado.

Ficheiros na pasta do serviço (`pki/<serviço>/`, `0700`):

    root.cert.pem   raiz da CA (copiada fora de banda)
    key.pem         chave privada do serviço (PKCS8 cifrada com a passphrase, 0600)
    cert.pem        certificado do serviço
    chain.pem       intermédia + raiz, como devolvidas pela CA

A chave é escrita **antes** do pedido: se o processo parar depois de a CA emitir o certificado,
a chave não se perde (o nome já ficou tomado por TOFU). O `cert.pem` é escrito por último,
e é a sua presença que marca a obtenção como concluída.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from src.ca import ca as ca_mod
from src.ca import policy, protocol
from src.ca.ca import CAError

ROOT_FILE = "root.cert.pem"
KEY_FILE = "key.pem"
CERT_FILE = "cert.pem"
CHAIN_FILE = "chain.pem"
TSA_KEY_BITS = 3072
DEFAULT_TIMEOUT = 10.0


class ClientError(Exception):
    """Erro do cliente: ficheiros em falta, resposta inválida ou não verificável."""


class CARequestError(ClientError):
    """A CA recusou o pedido; `status` é o código devolvido."""

    def __init__(self, status: int, message: str):
        super().__init__(f"A CA respondeu {status}: {message}")
        self.status = status


@dataclass(frozen=True)
class ServiceIdentity:
    """Chave e certificado de um serviço, já verificados contra a raiz local."""
    name: str
    key: object
    cert: x509.Certificate
    chain: tuple[x509.Certificate, ...]   # (intermédia, raiz)
    root: x509.Certificate

    @property
    def intermediate(self) -> x509.Certificate:
        return self.chain[0]

    @property
    def fingerprint(self) -> str:
        return ca_mod.fingerprint(self.cert)


# --- Ficheiros ---

def load_root(folder) -> x509.Certificate:
    """Lê a raiz copiada fora de banda; recusa se faltar ou não for uma raiz autoassinada."""
    path = Path(folder) / ROOT_FILE
    if not path.is_file():
        raise ClientError(f"Falta {path}: copiar a raiz da CA fora de banda e conferir a "
                          "impressão digital. O cliente nunca a pede à CA.")
    try:
        root = ca_mod._read_cert(path)
        ca_mod._check_root(root)
    except CAError as exc:
        raise ClientError(f"{path} não é uma raiz válida: {exc}") from exc
    return root


def _write_atomic(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _pem_all(certs) -> bytes:
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def _load_certs(data: bytes, what: str) -> list[x509.Certificate]:
    try:
        certs = x509.load_pem_x509_certificates(data)
    except ValueError as exc:
        raise ClientError(f"{what} ilegível.") from exc
    return certs


def _load_cert(pem: object, what: str) -> x509.Certificate:
    if not isinstance(pem, str):
        raise ClientError(f"{what} em falta na resposta da CA.")
    certs = _load_certs(pem.encode("ascii", "replace"), what)
    if len(certs) != 1:
        raise ClientError(f"{what}: esperado um só certificado.")
    return certs[0]


def _new_key(name: str):
    # A TSA assina tokens RFC 3161 com RSA-3072 (D2); os outros serviços usam ECDSA P-256,
    # que também assina pedidos à CA (protocol.py não aceita RSA).
    if policy.SERVICE_KINDS[name] == "tsa":
        return rsa.generate_private_key(65537, TSA_KEY_BITS)
    return ec.generate_private_key(ec.SECP256R1())


# --- Verificação ---

def _check_chain(chain: list[x509.Certificate], root: x509.Certificate) -> tuple[x509.Certificate, ...]:
    """A cadeia devolvida tem de ser (intermédia, raiz) e terminar na raiz local."""
    if len(chain) != 2 or chain[1] != root:
        raise ClientError("A cadeia devolvida não termina na raiz local.")
    return tuple(chain)


def _verify_tsa_certificate(cert: x509.Certificate, intermediate: x509.Certificate,
                            root: x509.Certificate, now: Optional[datetime]) -> None:
    """O certificado da TSA só tem a EKU timeStamping (o verificador de cliente da biblioteca
    exige clientAuth). Confirma-se aqui o essencial; cada token é depois verificado por
    completo com `openssl ts -verify` contra a raiz (`tsa.verify_token`)."""
    now = now or ca_mod._now()
    try:
        intermediate.verify_directly_issued_by(root)
        cert.verify_directly_issued_by(intermediate)
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound) as exc:
        raise ClientError(f"Certificado da TSA inválido: {exc}") from exc
    if not eku.critical or list(eku.value) != [ExtendedKeyUsageOID.TIME_STAMPING]:
        raise ClientError("O certificado da TSA tem de ter só a EKU timeStamping, crítica.")
    cns = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if cns != ["tsa"]:
        raise ClientError("Certificado da TSA com nome errado.")
    for c, what in ((root, "raiz"), (intermediate, "intermédia"), (cert, "TSA")):
        if not (c.not_valid_before_utc - ca_mod.CLOCK_SKEW <= now <= c.not_valid_after_utc):
            raise ClientError(f"Certificado da {what} fora da validade.")


def _verify_identity(name: str, key, cert: x509.Certificate, chain: tuple[x509.Certificate, ...],
                     root: x509.Certificate, now: Optional[datetime]) -> None:
    if not ca_mod._key_matches(key, cert):
        raise ClientError("O certificado não corresponde à chave do serviço.")
    if policy.SERVICE_KINDS[name] == "tsa":
        _verify_tsa_certificate(cert, chain[0], root, now)
        return
    try:
        ca_mod.verify_service_certificate(cert, root, [chain[0]], {name}, now=now)
    except CAError as exc:
        raise ClientError(f"Certificado de {name} inválido: {exc}") from exc


# --- Primeira execução de um serviço ---

def load_service_identity(name: str, folder, passphrase: str,
                          now: Optional[datetime] = None) -> ServiceIdentity:
    """Carrega e verifica um certificado já obtido (execuções seguintes, sem falar com a CA)."""
    folder = Path(folder)
    root = load_root(folder)
    for f in (KEY_FILE, CERT_FILE, CHAIN_FILE):
        if not (folder / f).is_file():
            raise ClientError(f"Falta {folder / f}.")
    try:
        key = ca_mod._read_key(folder / KEY_FILE, passphrase)
        cert = ca_mod._read_cert(folder / CERT_FILE)
    except CAError as exc:
        raise ClientError(str(exc)) from exc
    chain = _check_chain(_load_certs((folder / CHAIN_FILE).read_bytes(), "chain.pem"), root)
    _verify_identity(name, key, cert, chain, root, now)
    return ServiceIdentity(name, key, cert, chain, root)


def obtain_service_certificate(name: str, folder, socket_path, passphrase: str, *,
                               timeout: float = DEFAULT_TIMEOUT,
                               now: Optional[datetime] = None) -> ServiceIdentity:
    """1.ª execução de um serviço: gera a chave, pede o certificado (TOFU) e guarda-o.

    Idempotente: se o certificado já existir, só o carrega e verifica. Se a CA responder 409,
    o nome já foi tomado: se não foi este serviço, alguém chegou primeiro (avisar o
    administrador e comparar impressões digitais).
    """
    if name not in policy.SERVICE_KINDS:
        raise ClientError(f"Serviço desconhecido: {name!r}.")
    if not passphrase:
        raise ClientError("A chave do serviço tem de ser protegida por uma passphrase.")
    folder = Path(folder)
    root = load_root(folder)  # antes de criar o que quer que seja
    os.chmod(folder, 0o700)
    if (folder / CERT_FILE).exists():
        return load_service_identity(name, folder, passphrase, now)

    key_path = folder / KEY_FILE
    if key_path.exists():
        try:  # arranque anterior interrompido antes de receber o certificado
            key = ca_mod._read_key(key_path, passphrase)
        except CAError as exc:
            raise ClientError(str(exc)) from exc
    else:
        key = _new_key(name)
        ca_mod._write_key(key_path, key, passphrase)

    _, csr = ca_mod.generate_csr(name, key)
    request = protocol.build_request("service_certificate", {
        "name": name, "csr": csr.public_bytes(serialization.Encoding.PEM).decode("ascii")})
    response = _call(socket_path, request, timeout)
    cert = _load_cert(response.get("certificate"), "Certificado")
    chain_pem = response.get("chain")
    if not isinstance(chain_pem, str):
        raise ClientError("Cadeia em falta na resposta da CA.")
    chain = _check_chain(_load_certs(chain_pem.encode("ascii", "replace"), "Cadeia"), root)
    if response.get("fingerprint") != ca_mod.fingerprint(cert):
        raise ClientError("A impressão digital devolvida não corresponde ao certificado.")
    _verify_identity(name, key, cert, chain, root, now)

    _write_atomic(folder / CHAIN_FILE, _pem_all(chain))
    _write_atomic(folder / CERT_FILE, _pem_all([cert]))  # por último: marca a conclusão
    return ServiceIdentity(name, key, cert, chain, root)


def _call(socket_path, request: dict, timeout: float) -> dict:
    try:
        response = protocol.call(socket_path, request, timeout)
    except (OSError, protocol.ProtocolError) as exc:
        raise ClientError(f"Não foi possível falar com a CA em {socket_path}: {exc}") from exc
    status = response.get("status")
    if status != 200:
        raise CARequestError(status if isinstance(status, int) else 0,
                             str(response.get("error", "sem detalhes")))
    return response


# --- Pedidos assinados (Coordinator) ---

class CAClient:
    """Pedidos assinados com a chave do certificado de serviço (na prática, o Coordinator).

    A CA decide quem pode pedir o quê; aqui só se assina e se verifica cada resposta
    contra a raiz local antes de a devolver.
    """

    def __init__(self, socket_path, identity: ServiceIdentity, *,
                 timeout: float = DEFAULT_TIMEOUT):
        self.socket_path = socket_path
        self.identity = identity
        self.timeout = timeout

    def _signed(self, op: str, params: dict[str, str]) -> dict:
        try:
            request = protocol.build_request(op, params, private_key=self.identity.key,
                                             certificate=self.identity.cert)
        except protocol.AuthError as exc:
            raise ClientError(str(exc)) from exc
        return _call(self.socket_path, request, self.timeout)

    def health(self) -> bool:
        return _call(self.socket_path, protocol.build_request("health"), self.timeout).get("state") == "ok"

    def issue_member_certificate(self, member_id: str, csr: x509.CertificateSigningRequest,
                                 now: Optional[datetime] = None
                                 ) -> tuple[x509.Certificate, tuple[x509.Certificate, ...]]:
        """Pede o certificado de login de um membro (CSR Ed25519 enviado pelo membro).

        Devolve (certificado, cadeia) depois de confirmar que é um certificado de membro
        válido até à raiz, com o `member_id` pedido e a chave do CSR.
        """
        response = self._signed("member_certificate", {
            "member_id": member_id,
            "csr": csr.public_bytes(serialization.Encoding.PEM).decode("ascii")})
        cert = _load_cert(response.get("certificate"), "Certificado de membro")
        chain_pem = response.get("chain")
        if not isinstance(chain_pem, str):
            raise ClientError("Cadeia em falta na resposta da CA.")
        chain = _check_chain(_load_certs(chain_pem.encode("ascii", "replace"), "Cadeia"),
                             self.identity.root)
        try:
            got = ca_mod.verify_member_certificate(cert, self.identity.root, [chain[0]], now=now)
        except CAError as exc:
            raise ClientError(f"Certificado de membro inválido: {exc}") from exc
        if got != member_id:
            raise ClientError("A CA devolveu um certificado para outro member_id.")
        if ca_mod._spki(cert.public_key()) != ca_mod._spki(csr.public_key()):
            raise ClientError("O certificado de membro não corresponde à chave do CSR.")
        if response.get("serial") != ca_mod.serial_to_hex(cert.serial_number):
            raise ClientError("O serial devolvido não corresponde ao certificado.")
        return cert, chain

    def revoke_member(self, serial: int, reason: str = "unspecified",
                      not_older_than: Optional[int] = None,
                      now: Optional[datetime] = None) -> x509.CertificateRevocationList:
        """Revoga um certificado de membro e devolve a CRL nova, já verificada e com o serial."""
        response = self._signed("revoke", {"serial": ca_mod.serial_to_hex(serial), "reason": reason})
        crl = self._verify_crl(response.get("crl"), not_older_than, now)
        if not ca_mod.crl_contains(crl, serial):
            raise ClientError("A CRL devolvida não contém o serial revogado.")
        return crl

    def current_crl(self, not_older_than: Optional[int] = None,
                    now: Optional[datetime] = None) -> x509.CertificateRevocationList:
        """CRL atual, verificada. `not_older_than` é o cRLNumber da última aceite: uma CRL
        com número inferior é recusada (a CA pode devolver a mesma enquanto for válida)."""
        return self._verify_crl(self._signed("crl", {}).get("crl"), not_older_than, now)

    def _verify_crl(self, pem: object, not_older_than: Optional[int],
                    now: Optional[datetime]) -> x509.CertificateRevocationList:
        if not isinstance(pem, str):
            raise ClientError("CRL em falta na resposta da CA.")
        try:
            crl = x509.load_pem_x509_crl(pem.encode("ascii", "replace"))
            ca_mod.verify_crl(crl, self.identity.root, self.identity.intermediate, now=now)
        except (ValueError, CAError) as exc:
            raise ClientError(f"CRL inválida: {exc}") from exc
        if not_older_than is not None and ca_mod.crl_number(crl) < not_older_than:
            raise ClientError(f"CRL mais antiga do que a última aceite ({ca_mod.crl_number(crl)} "
                              f"< {not_older_than}).")
        return crl

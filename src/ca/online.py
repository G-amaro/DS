"""Camada online da CA: quem pode pedir o quê (passo 5a).

Não tem rede: recebe PEMs e o certificado do cliente já extraído da ligação TLS.
O transporte HTTPS (biblioteca padrão, certificado do cliente via `getpeercert`)
fica para o serviço (passo 5b), que só converte as exceções daqui em códigos HTTP.

Regras:
- Serviços (coordinator, arbiter, gateway, kafka, tsa): TOFU. Cada nome da tabela
  `services.json` só pode ser pedido uma vez; o primeiro pedido válido fica com o
  nome. CN, SAN e EKU vêm da tabela e do código, nunca do CSR.
- Certificados de membro e revogações: só o Coordinator (mTLS). Só certificados de
  membro podem ser revogados por esta via.
- CRL: só Coordinator, Arbiter e Kafka; nunca membros.

A CA só vê `member_id` e a chave de login (Ed25519) de cada membro: nunca `pk_E` nem
`sk_enc`, por isso não consegue ligar relatórios a membros.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.ca import ca as ca_mod
from src.ca.ca import CAError, CertificateAuthority

# Tipo de cada serviço (fixo no código; a tabela só dá os nomes de rede).
SERVICE_KINDS = {
    "coordinator": "server",
    "arbiter": "server",
    "gateway": "server",
    "kafka": "server",
    "tsa": "tsa",  # certificado de carimbos (RFC 3161) + certificado TLS
}
MEMBER_ISSUERS = frozenset({"coordinator"})            # pedem certificados de membro e revogam
CRL_READERS = frozenset({"coordinator", "arbiter", "kafka"})  # nunca membros
TSA_MIN_RSA_BITS = 3072

SERVICES_FILE = "services.json"
CRL_FILE = "crl.pem"
MAX_CSR_LEN = 8192  # um CSR PEM nosso tem < 2 KB


class OnlineError(Exception):
    """Erro de um pedido à CA online; `status` é o código HTTP correspondente."""
    status = 400


class BadRequest(OnlineError):
    status = 400


class Forbidden(OnlineError):
    status = 403


class Conflict(OnlineError):
    status = 409


@dataclass(frozen=True)
class ServiceSpec:
    """Nomes de rede de um serviço (SAN do certificado), decididos pelo administrador."""
    dns: tuple[str, ...]
    ips: tuple[str, ...]


def load_services(path) -> dict[str, ServiceSpec]:
    """Lê e valida a tabela de serviços.

    Formato: {"gateway": {"dns": ["gateway.lan"], "ips": ["10.0.0.3"]}, ...}
    Só nomes de SERVICE_KINDS; cada serviço precisa de pelo menos um DNS ou IP.
    """
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError) as exc:
        raise CAError(f"Não foi possível ler a tabela de serviços {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise CAError("A tabela de serviços tem de ser um objeto JSON.")
    services: dict[str, ServiceSpec] = {}
    for name, entry in data.items():
        if name not in SERVICE_KINDS:
            raise CAError(f"Serviço desconhecido na tabela: {name!r}.")
        if not isinstance(entry, dict) or not set(entry) <= {"dns", "ips"}:
            raise CAError(f"Entrada inválida para {name}: só são aceites 'dns' e 'ips'.")
        dns, ips = entry.get("dns", []), entry.get("ips", [])
        if not all(isinstance(v, list) and all(isinstance(x, str) for x in v) for v in (dns, ips)):
            raise CAError(f"Entrada inválida para {name}: 'dns' e 'ips' são listas de texto.")
        ca_mod._build_sans(dns, ips)  # pelo menos um nome; IPs válidos
        services[name] = ServiceSpec(tuple(dns), tuple(ips))
    return services


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _load_csr(pem: object) -> x509.CertificateSigningRequest:
    if not isinstance(pem, str) or not pem or len(pem) > MAX_CSR_LEN:
        raise BadRequest("CSR em falta ou demasiado grande.")
    try:
        return x509.load_pem_x509_csr(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise BadRequest(f"CSR ilegível: {exc}") from exc


def _validate(csr: x509.CertificateSigningRequest):
    try:
        return ca_mod.validate_csr(csr)
    except CAError as exc:
        raise BadRequest(str(exc)) from exc


class CAService:
    """Autorização e TOFU por cima da `CertificateAuthority`.

    Um lock serializa todas as operações que alteram o estado: dois pedidos TOFU
    simultâneos para o mesmo nome nunca recebem os dois um certificado.
    """

    def __init__(self, ca: CertificateAuthority, services: dict[str, ServiceSpec]):
        self.ca = ca
        self.services = dict(services)
        self._lock = threading.Lock()

    def _chain_pem(self) -> str:
        return "".join(_pem(c) for c in self.ca.chain)

    def _authorize(self, peer: Optional[x509.Certificate], allowed: frozenset[str],
                   now: Optional[datetime]) -> str:
        """Confirma que o cliente TLS é um dos serviços `allowed`, emitido por nós e não revogado."""
        if peer is None:
            raise Forbidden("Pedido sem certificado de cliente.")
        try:
            name = ca_mod.verify_service_certificate(
                peer, self.ca.root_cert, [self.ca.cert], set(allowed), now=now)
        except CAError as exc:
            raise Forbidden(str(exc)) from exc
        if self.ca.issued_kind(peer.serial_number) != "server":
            raise Forbidden("Certificado de cliente desconhecido para esta CA.")
        if self.ca.is_revoked(peer.serial_number):
            raise Forbidden("Certificado de cliente revogado.")
        return name

    # --- Serviços (TOFU) ---

    def request_service_certificate(self, name: str, csr_pem: str,
                                    tls_csr_pem: Optional[str] = None,
                                    now: Optional[datetime] = None) -> dict:
        """Primeiro pedido de certificado de um serviço; os seguintes dão Conflict.

        Para a TSA, `csr_pem` é o da chave de carimbos (RSA >= 3072) e `tls_csr_pem` o do TLS;
        os dois são validados antes de emitir qualquer um, para o nome não ficar meio tomado.
        """
        spec = self.services.get(name)
        if spec is None:
            raise Forbidden(f"Serviço {name!r} não consta da tabela da CA.")
        kind = SERVICE_KINDS[name]
        csr = _load_csr(csr_pem)
        if kind == "tsa":
            if tls_csr_pem is None:
                raise BadRequest("A TSA precisa de dois CSRs: carimbos e TLS.")
            tls_csr = _load_csr(tls_csr_pem)
            key = _validate(csr)
            if not isinstance(key, rsa.RSAPublicKey) or key.key_size < TSA_MIN_RSA_BITS:
                raise BadRequest(f"A chave de carimbos da TSA tem de ser RSA >= {TSA_MIN_RSA_BITS}.")
            _validate(tls_csr)
        else:
            if tls_csr_pem is not None:
                raise BadRequest("Só a TSA envia um segundo CSR.")
            tls_csr = csr
            _validate(csr)

        with self._lock:
            if self.ca.service_claimed(name):
                raise Conflict(f"O serviço {name!r} já tem certificado (TOFU).")
            try:
                result = {}
                if kind == "tsa":
                    result["tsa_certificate"] = _pem(self.ca.issue_tsa_cert(csr, name, now=now))
                tls = self.ca.issue_server_cert(tls_csr, name, list(spec.dns), list(spec.ips), now=now)
            except CAError as exc:
                raise BadRequest(str(exc)) from exc
        result.update(certificate=_pem(tls), chain=self._chain_pem(),
                      fingerprint=ca_mod.fingerprint(tls))
        return result

    # --- Membros (só o Coordinator) ---

    def issue_member_certificate(self, peer: Optional[x509.Certificate], member_id: str,
                                 csr_pem: str, now: Optional[datetime] = None) -> dict:
        self._authorize(peer, MEMBER_ISSUERS, now)
        csr = _load_csr(csr_pem)
        with self._lock:
            try:
                cert = self.ca.issue_member_cert(csr, member_id, now=now)
            except CAError as exc:
                raise BadRequest(str(exc)) from exc
        return {"certificate": _pem(cert), "chain": self._chain_pem(),
                "serial": ca_mod.serial_to_hex(cert.serial_number)}

    def revoke_member(self, peer: Optional[x509.Certificate], serial_hex: str,
                      reason: str = "unspecified", now: Optional[datetime] = None) -> str:
        """Revoga um certificado de membro e devolve a CRL nova (PEM)."""
        self._authorize(peer, MEMBER_ISSUERS, now)
        try:
            serial = int(serial_hex, 16)
        except (TypeError, ValueError) as exc:
            raise BadRequest("Serial inválido (esperado hexadecimal).") from exc
        kind = self.ca.issued_kind(serial)
        if kind is None:
            raise BadRequest("Serial não emitido por esta CA.")
        if kind != "member":
            raise Forbidden("Por esta via só se revogam certificados de membro.")
        with self._lock:
            try:
                self.ca.revoke(serial, reason, now=now)
            except CAError as exc:
                raise BadRequest(str(exc)) from exc
            crl = self._new_crl(now)
        return crl.public_bytes(serialization.Encoding.PEM).decode("ascii")

    # --- CRL (Coordinator, Arbiter, Kafka) ---

    def current_crl(self, peer: Optional[x509.Certificate], now: Optional[datetime] = None) -> str:
        """CRL atual; é renovada quando passa a meio da validade (ou se faltar/for inválida)."""
        self._authorize(peer, CRL_READERS, now)
        now = now or ca_mod._now()
        with self._lock:
            crl = self._stored_crl(now)
            if crl is None or now >= crl.last_update_utc + (crl.next_update_utc - crl.last_update_utc) / 2:
                crl = self._new_crl(now)
        return crl.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def _crl_path(self) -> Path:
        return self.ca.directory / CRL_FILE

    def _stored_crl(self, now: datetime) -> Optional[x509.CertificateRevocationList]:
        try:
            crl = x509.load_pem_x509_crl(self._crl_path().read_bytes())
            return ca_mod.verify_crl(crl, self.ca.root_cert, self.ca.cert, now=now)
        except (OSError, ValueError, CAError):
            return None  # em falta, ilegível ou expirada: emite-se uma nova

    def _new_crl(self, now: Optional[datetime]) -> x509.CertificateRevocationList:
        crl = self.ca.issue_crl(now=now)
        fd, tmp = tempfile.mkstemp(dir=self.ca.directory, prefix=".crl-")
        with os.fdopen(fd, "wb") as f:
            f.write(crl.public_bytes(serialization.Encoding.PEM))
        os.replace(tmp, self._crl_path())
        return crl

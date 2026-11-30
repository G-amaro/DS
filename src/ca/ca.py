"""CA privada da federação.

Não tem interface de linha de comandos: é usada através desta API pelo serviço
online da CA, que por sua vez só é chamado pelas restantes entidades (o
Coordinator, no caso dos membros).

Hierarquia de dois níveis:
- raiz (autoassinada, pathLen=1): só assina a intermédia; a sua chave só é
  decifrada quando a intermédia ainda não existe e pode depois ser retirada
  do dispositivo (raiz offline);
- intermédia de emissão (pathLen=0): assina todos os certificados finais e as
  CRLs; é a única chave privada que o serviço online mantém em memória.

`CertificateAuthority.bootstrap` é idempotente: cria apenas o que falta (raiz,
intermédia, certificado TLS da própria CA) e falha fechada perante qualquer
estado inconsistente, sem regenerar nada por iniciativa própria.

Responsabilidades (ver plano, secção 4 e passo 2):
- gerar a raiz e a intermédia;
- assinar CSRs de servidores (Kafka, Coordinator, Arbiter, Gateway), da TSA
  (extensão timeStamping) e certificados de login de membros (clientAuth);
- assinar CRLs (RFC 5280) com cRLNumber crescente e nextUpdate;
- oferecer verificação de certificados e de CRLs para os restantes serviços;
- exportar keystore/truststore PKCS12 para o Kafka.

A CA nunca emite credenciais de publicação: esse papel é do Coordinator.
O assunto (subject) e as extensões dos certificados são decididos pela CA,
nunca copiados do CSR; do CSR só se aproveita a chave pública, depois de
verificada a prova de posse (assinatura do CSR).

Requer cryptography >= 43 (x509.verification).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.x509 import verification
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT_VALIDITY_DAYS = 3650
ISSUING_VALIDITY_DAYS = 1825
LEAF_VALIDITY_DAYS = 365
CRL_VALIDITY_DAYS = 30
CLOCK_SKEW = timedelta(minutes=5)
MIN_RSA_BITS = 3072  # igual ao crypto.py; abaixo disto o CSR é recusado

ROOT_KEY_FILE = "root.key.pem"
ROOT_CERT_FILE = "root.cert.pem"
ISSUING_KEY_FILE = "issuing.key.pem"
ISSUING_CERT_FILE = "issuing.cert.pem"
TLS_KEY_FILE = "tls.key.pem"
TLS_CERT_FILE = "tls.cert.pem"
STATE_FILE = "ca_state.json"
TLS_KIND = "ca-tls"  # tipo, no estado, do certificado TLS da própria CA
MEMBER_URI_PREFIX = "urn:fed:member:"  # SAN dos certificados de membro
_MEMBER_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")

REVOCATION_REASONS = {
    "unspecified": None,  # RFC 5280: omitir a extensão
    "key_compromise": x509.ReasonFlags.key_compromise,
    "affiliation_changed": x509.ReasonFlags.affiliation_changed,
    "superseded": x509.ReasonFlags.superseded,
    "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
}


class CAError(Exception):
    """Erro genérico da CA (certificados, estado, ficheiros)."""


class CSRError(CAError):
    """CSR inválido ou com chave não aceite."""


class CRLError(CAError):
    """CRL inválida, expirada ou antiga."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sign_hash(key) -> Optional[hashes.HashAlgorithm]:
    """Ed25519 assina sem hash externo; as restantes usam SHA-256."""
    return None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()


def _write_private(path: Path, data: bytes) -> None:
    """Escreve um ficheiro com chave privada com permissões 0600."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def fingerprint(cert: x509.Certificate) -> str:
    """Impressão digital SHA-256 (hex minúsculo) do certificado, para confirmar fora de banda."""
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def serial_to_hex(serial: int) -> str:
    return format(serial, "x")


# --- CSR ---

def generate_csr(common_name: str, private_key=None):
    """Gera (chave privada, CSR). Por omissão usa ECDSA P-256; aceita Ed25519 ou outra chave.

    Auxiliar para os serviços e para os membros (que usam Ed25519 para o login).
    """
    if private_key is None:
        private_key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(private_key, _sign_hash(private_key))
    )
    return private_key, csr


def validate_csr(csr: x509.CertificateSigningRequest):
    """Verifica a prova de posse do CSR e a robustez da chave. Devolve a chave pública."""
    if not csr.is_signature_valid:
        raise CSRError("Assinatura do CSR inválida (sem prova de posse da chave privada).")
    pub = csr.public_key()
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return pub
    if isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.curve.name not in ("secp256r1", "secp384r1"):
            raise CSRError(f"Curva elíptica não aceite: {pub.curve.name}.")
        return pub
    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < MIN_RSA_BITS:
            raise CSRError(f"Chave RSA com menos de {MIN_RSA_BITS} bits.")
        return pub
    raise CSRError(f"Tipo de chave não suportado (aceites: Ed25519, ECDSA P-256/P-384, RSA >= {MIN_RSA_BITS}).")


# --- Verificação (usada pelos outros serviços) ---
#
# A validação de caminho (RFC 5280) é a da própria biblioteca (cryptography.x509.verification):
# cadeia folha → intermédia → raiz, pathLen, KeyUsage, EKU, validade, extensões críticas e SAN.
# Não se reimplementa: aqui só se acrescentam as regras da federação (OU, member_id).

def _member_uri(member_id: str) -> str:
    return f"{MEMBER_URI_PREFIX}{member_id}"


def _check_root(root_cert: x509.Certificate) -> None:
    """Só a raiz (autoassinada e CA) é âncora de confiança.

    A `verification.Store` aceitaria qualquer certificado como âncora, incluindo a
    intermédia; isso validaria cadeias que não chegam à raiz.
    """
    try:
        root_cert.verify_directly_issued_by(root_cert)
        bc = root_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound) as exc:
        raise CAError("A âncora de confiança tem de ser a raiz autoassinada.") from exc
    if not bc.ca:
        raise CAError("A âncora de confiança tem de ser um certificado de CA.")


def _policy(root_cert: x509.Certificate, now: Optional[datetime]) -> verification.PolicyBuilder:
    _check_root(root_cert)
    return (verification.PolicyBuilder()
            .store(verification.Store([root_cert]))
            .time(now or _now()))


def verify_member_certificate(cert: x509.Certificate, root_cert: x509.Certificate,
                              intermediates: list[x509.Certificate],
                              now: Optional[datetime] = None) -> str:
    """Valida um certificado de login de membro até à raiz e devolve o member_id.

    Exige EKU clientAuth (verificador de cliente da biblioteca), OU=members e um SAN
    `urn:fed:member:<id>` igual ao CN.
    """
    try:
        verified = _policy(root_cert, now).build_client_verifier().verify(cert, intermediates)
    except verification.VerificationError as exc:
        raise CAError(f"Certificado de membro inválido: {exc}") from exc
    units = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)]
    cns = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if units != ["members"] or len(cns) != 1:
        raise CAError("Não é um certificado de login de membro (OU/CN).")
    member_id = cns[0]
    uris = [g.value for g in (verified.subjects or [])
            if isinstance(g, x509.UniformResourceIdentifier)]
    if uris != [_member_uri(member_id)] or not _MEMBER_ID_RE.fullmatch(member_id):
        raise CAError("SAN do certificado de membro não corresponde ao member_id.")
    return member_id


def verify_server_certificate(cert: x509.Certificate, root_cert: x509.Certificate,
                              intermediates: list[x509.Certificate], host: str,
                              now: Optional[datetime] = None) -> None:
    """Valida um certificado de servidor até à raiz para o nome `host` (DNS ou IP).

    Exige EKU serverAuth e que `host` conste do SAN.
    """
    try:
        subject: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        subject = x509.DNSName(host)
    try:
        _policy(root_cert, now).build_server_verifier(subject).verify(cert, intermediates)
    except (verification.VerificationError, ValueError) as exc:
        raise CAError(f"Certificado de servidor inválido para {host}: {exc}") from exc


def verify_service_certificate(cert: x509.Certificate, root_cert: x509.Certificate,
                               intermediates: list[x509.Certificate], allowed: set[str],
                               now: Optional[datetime] = None) -> str:
    """Valida o certificado de um serviço que se liga como cliente TLS e devolve o seu nome.

    Exige EKU clientAuth (verificador de cliente da biblioteca), OU=servers e um CN que esteja
    em `allowed` (ex.: {"coordinator"} para pedir certificados de membro).
    """
    try:
        _policy(root_cert, now).build_client_verifier().verify(cert, intermediates)
    except verification.VerificationError as exc:
        raise CAError(f"Certificado de serviço inválido: {exc}") from exc
    units = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)]
    cns = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if units != ["servers"] or len(cns) != 1 or cns[0] not in allowed:
        raise CAError("Serviço não autorizado para este pedido.")
    return cns[0]


def verify_crl(crl: x509.CertificateRevocationList, root_cert: x509.Certificate,
               issuing_cert: x509.Certificate, now: Optional[datetime] = None,
               previous_number: Optional[int] = None) -> x509.CertificateRevocationList:
    """Valida uma CRL assinada pela intermédia.

    1. A intermédia foi emitida pela raiz, é CA com cRLSign e está (tal como a raiz) válida.
    2. Emissor, assinatura, lastUpdate não futuro, nextUpdate não ultrapassado, cRLNumber.

    `previous_number` é o cRLNumber da última CRL aceite; uma CRL com número igual ou
    inferior é recusada (antiga ou repetida). Os servidores devem guardar o último número.
    """
    now = now or _now()
    try:
        issuing_cert.verify_directly_issued_by(root_cert)
        bc = issuing_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = issuing_cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound) as exc:
        raise CRLError(f"Intermédia não emitida por esta raiz ou mal formada: {exc}") from exc
    if not bc.ca or not ku.crl_sign:
        raise CRLError("A intermédia não está autorizada a assinar CRLs.")
    for cert, what in ((root_cert, "raiz"), (issuing_cert, "intermédia")):
        if not (cert.not_valid_before_utc - CLOCK_SKEW <= now <= cert.not_valid_after_utc):
            raise CRLError(f"Certificado da {what} fora da validade.")
    if crl.issuer != issuing_cert.subject:
        raise CRLError("CRL de outro emissor.")
    if not crl.is_signature_valid(issuing_cert.public_key()):
        raise CRLError("Assinatura da CRL inválida.")
    if crl.last_update_utc > now + CLOCK_SKEW:
        raise CRLError("CRL com data de emissão no futuro.")
    if crl.next_update_utc is None or crl.next_update_utc <= now:
        raise CRLError("CRL expirada (nextUpdate ultrapassado).")
    try:
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound as exc:
        raise CRLError("CRL sem cRLNumber.") from exc
    if previous_number is not None and number <= previous_number:
        raise CRLError(f"CRL antiga ou repetida (número {number} <= {previous_number}).")
    return crl


def crl_number(crl: x509.CertificateRevocationList) -> int:
    return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number


def crl_contains(crl: x509.CertificateRevocationList, serial: int) -> bool:
    """True se o serial consta da CRL."""
    return crl.get_revoked_certificate_by_serial_number(serial) is not None


# --- PKCS12 (Kafka) ---

def to_pkcs12(private_key, cert: x509.Certificate, chain: list[x509.Certificate],
              password: str, name: str) -> bytes:
    """Keystore PKCS12 (chave, certificado e cadeia [intermédia, raiz]) para o broker Kafka."""
    if not chain:
        raise CAError("A keystore precisa da cadeia (pelo menos a intermédia).")
    return pkcs12.serialize_key_and_certificates(
        name.encode("utf-8"), private_key, cert, list(chain),
        serialization.BestAvailableEncryption(password.encode("utf-8")),
    )


def to_truststore(root_cert: x509.Certificate, password: str, name: str = "federation-ca") -> bytes:
    """Truststore PKCS12 só com a raiz da CA (formato lido pelo Java)."""
    if root_cert.issuer != root_cert.subject:
        raise CAError("A truststore só leva a raiz (certificado autoassinado).")
    entry = pkcs12.PKCS12Certificate(root_cert, name.encode("utf-8"))
    return pkcs12.serialize_java_truststore(
        [entry], serialization.BestAvailableEncryption(password.encode("utf-8"))
    )


# --- Auxiliares da hierarquia ---

def _ca_key_usage() -> x509.KeyUsage:
    """KeyUsage das CAs (raiz e intermédia): só assinar certificados e CRLs."""
    return x509.KeyUsage(
        digital_signature=False, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=True,
        crl_sign=True, encipher_only=False, decipher_only=False)


def _spki(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)


def _key_matches(key, cert: x509.Certificate) -> bool:
    return _spki(key.public_key()) == _spki(cert.public_key())


def _write_key(path: Path, key, passphrase: str) -> None:
    """Chave privada em PKCS8 cifrada com a passphrase, permissões 0600."""
    _write_private(path, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode("utf-8"))))


def _read_key(path: Path, passphrase: str):
    try:
        return serialization.load_pem_private_key(path.read_bytes(),
                                                  password=passphrase.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise CAError(f"Não foi possível abrir {path.name} "
                      "(passphrase errada ou ficheiro corrompido).") from exc


def _read_cert(path: Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(path.read_bytes())
    except ValueError as exc:
        raise CAError(f"Certificado {path.name} corrompido.") from exc


def _write_cert(path: Path, cert: x509.Certificate) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _build_sans(dns_names, ip_addresses) -> list[x509.GeneralName]:
    sans: list[x509.GeneralName] = [x509.DNSName(n) for n in (dns_names or [])]
    try:
        sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in (ip_addresses or [])]
    except ValueError as exc:
        raise CAError(f"Endereço IP inválido: {exc}") from exc
    if not sans:
        raise CAError("Um certificado de servidor precisa de pelo menos um DNS ou IP no SAN.")
    return sans


def _make_root(organization: str, days: int, now: datetime):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, f"{organization} Root CA"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW)
        .not_valid_after(now + timedelta(days=days))
        # pathLen=1: permite exatamente uma CA (a intermédia) abaixo da raiz.
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(_ca_key_usage(), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _make_issuing(root_key, root_cert: x509.Certificate, days: int, now: datetime):
    key = ec.generate_private_key(ec.SECP256R1())
    org = root_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value
    not_after = min(now + timedelta(days=days), root_cert.not_valid_after_utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{org} Issuing CA"),
        ]))
        .issuer_name(root_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW).not_valid_after(not_after)
        # pathLen=0: a intermédia só emite certificados finais, nunca outras CAs.
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_ca_key_usage(), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_cert.public_key()),
                       critical=False)
        .sign(root_key, hashes.SHA256())
    )
    return key, cert


def _check_valid(cert: x509.Certificate, what: str, now: datetime) -> None:
    if now > cert.not_valid_after_utc:
        raise CAError(f"{what} expirou em {_iso(cert.not_valid_after_utc)}; renovar manualmente.")
    if now + CLOCK_SKEW < cert.not_valid_before_utc:
        raise CAError(f"{what} ainda não é válido (relógio errado?).")


# --- A CA ---

class CertificateAuthority:
    """CA privada com estado persistido (certificados emitidos, revogados, cRLNumber).

    Depois do arranque, o objeto só guarda a chave privada da intermédia (`key`), o
    certificado da intermédia (`cert`, emissor de tudo) e o da raiz (`root_cert`).
    """

    def __init__(self, directory: Path, key, cert: x509.Certificate,
                 root_cert: x509.Certificate, state: dict):
        self.directory = Path(directory)
        self.key = key
        self.cert = cert
        self.root_cert = root_cert
        self._state = state

    # arranque

    @classmethod
    def bootstrap(cls, directory, passphrase: str, *,
                  tls_dns: Optional[list[str]] = None, tls_ips: Optional[list[str]] = None,
                  organization: str = "Federation",
                  root_days: int = ROOT_VALIDITY_DAYS, issuing_days: int = ISSUING_VALIDITY_DAYS,
                  now: Optional[datetime] = None) -> "CertificateAuthority":
        """Arranque idempotente: cria só o que falta e devolve a CA pronta a emitir.

        1. Raiz: criada apenas se a pasta estiver vazia.
        2. Intermédia: criada (com a chave da raiz) se faltar e ainda não houver
           certificados emitidos; caso contrário, erro.
        3. Certificado TLS da CA: emitido pela intermédia se faltar, se tiver
           expirado ou se não tiver sido emitido pela intermédia atual.

        Qualquer estado parcial ou inconsistente dá CAError sem alterar nada.
        `tls_dns`/`tls_ips` só são usados quando o certificado TLS é (re)emitido;
        por omissão, localhost e 127.0.0.1.
        """
        if not passphrase:
            raise CAError("As chaves da CA têm de ser protegidas por uma passphrase.")
        if tls_dns is None and tls_ips is None:
            tls_dns, tls_ips = ["localhost"], ["127.0.0.1"]
        sans = _build_sans(tls_dns, tls_ips)  # valida já, antes de criar o que quer que seja
        now = now or _now()
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        p = {name: directory / name for name in (
            ROOT_KEY_FILE, ROOT_CERT_FILE, ISSUING_KEY_FILE, ISSUING_CERT_FILE,
            TLS_KEY_FILE, TLS_CERT_FILE, STATE_FILE)}
        has = {name: path.exists() for name, path in p.items()}

        # Pares chave/certificado: só a chave da raiz pode faltar (raiz retirada para offline).
        if has[ROOT_KEY_FILE] and not has[ROOT_CERT_FILE]:
            raise CAError("Estado inconsistente: existe root.key.pem sem root.cert.pem.")
        for k, c in ((ISSUING_KEY_FILE, ISSUING_CERT_FILE), (TLS_KEY_FILE, TLS_CERT_FILE)):
            if has[k] != has[c]:
                raise CAError(f"Estado inconsistente: {k} e {c} têm de existir os dois ou nenhum.")

        # 1. Raiz
        if not has[ROOT_CERT_FILE]:
            if any(has.values()):
                raise CAError("Estado inconsistente: há ficheiros da CA mas falta root.cert.pem.")
            root_key, root_cert = _make_root(organization, root_days, now)
            _write_key(p[ROOT_KEY_FILE], root_key, passphrase)
            _write_cert(p[ROOT_CERT_FILE], root_cert)
            del root_key
            # O estado é criado logo a seguir à raiz: se o arranque for interrompido
            # antes da intermédia, o próximo arranque ainda a pode criar.
            state = {"version": 2, "crl_number": 0, "issued": {}, "revoked": {}}
            ca = cls(directory, None, None, root_cert, state)
            ca._save()
            has[ROOT_KEY_FILE] = has[STATE_FILE] = True
        root_cert = _read_cert(p[ROOT_CERT_FILE])
        try:
            root_cert.verify_directly_issued_by(root_cert)
            bc = root_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound) as exc:
            raise CAError(f"root.cert.pem não é uma raiz autoassinada válida: {exc}") from exc
        if not bc.ca:
            raise CAError("root.cert.pem não é um certificado de CA.")
        _check_valid(root_cert, "O certificado da raiz", now)

        if not has[STATE_FILE]:
            raise CAError("Estado inconsistente: falta ca_state.json (emitidos, revogados, "
                          "cRLNumber); não é recriado para não perder revogações.")
        try:
            state = json.loads(p[STATE_FILE].read_text())
        except ValueError as exc:
            raise CAError("ca_state.json corrompido.") from exc

        # 2. Intermédia
        if not has[ISSUING_CERT_FILE]:
            issued = [s for s, info in state["issued"].items() if info.get("kind") != TLS_KIND]
            if issued:
                raise CAError(
                    f"Falta a intermédia mas já foram emitidos {len(issued)} certificados: "
                    "uma intermédia nova não os validaria nem às CRLs. Repor a intermédia original.")
            if not has[ROOT_KEY_FILE]:
                raise CAError("Falta a intermédia e root.key.pem não está presente: "
                              "trazer a chave da raiz para a recriar.")
            root_key = _read_key(p[ROOT_KEY_FILE], passphrase)
            if not _key_matches(root_key, root_cert):
                raise CAError("root.key.pem não corresponde a root.cert.pem.")
            issuing_key, issuing_cert = _make_issuing(root_key, root_cert, issuing_days, now)
            del root_key  # a chave da raiz não sai desta função
            _write_key(p[ISSUING_KEY_FILE], issuing_key, passphrase)
            _write_cert(p[ISSUING_CERT_FILE], issuing_cert)
        else:
            issuing_cert = _read_cert(p[ISSUING_CERT_FILE])
            try:
                issuing_cert.verify_directly_issued_by(root_cert)
            except (ValueError, TypeError, InvalidSignature) as exc:
                raise CAError("issuing.cert.pem não foi emitido por esta raiz.") from exc
            issuing_key = _read_key(p[ISSUING_KEY_FILE], passphrase)
            if not _key_matches(issuing_key, issuing_cert):
                raise CAError("issuing.key.pem não corresponde a issuing.cert.pem.")
        _check_valid(issuing_cert, "O certificado da intermédia", now)

        ca = cls(directory, issuing_key, issuing_cert, root_cert, state)

        # 3. Certificado TLS da própria CA
        reissue = not has[TLS_CERT_FILE]
        if not reissue:
            tls_cert = _read_cert(p[TLS_CERT_FILE])
            tls_key = _read_key(p[TLS_KEY_FILE], passphrase)
            if not _key_matches(tls_key, tls_cert):
                raise CAError("tls.key.pem não corresponde a tls.cert.pem.")
            try:
                tls_cert.verify_directly_issued_by(issuing_cert)
                reissue = now > tls_cert.not_valid_after_utc
            except (ValueError, TypeError, InvalidSignature):
                reissue = True  # emitido por uma intermédia anterior
        if reissue:
            tls_key, csr = generate_csr("ca")
            tls_cert = ca._issue(
                csr, "ca", TLS_KIND, "servers", ca._signature_only_usage(),
                [(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False),
                 (x509.SubjectAlternativeName(sans), False)],
                LEAF_VALIDITY_DAYS, now)
            _write_key(p[TLS_KEY_FILE], tls_key, passphrase)
            _write_cert(p[TLS_CERT_FILE], tls_cert)
        return ca

    def _save(self) -> None:
        """Escrita atómica do estado."""
        fd, tmp = tempfile.mkstemp(dir=self.directory, prefix=".state-")
        with os.fdopen(fd, "w") as f:
            json.dump(self._state, f, indent=2, sort_keys=True)
        os.replace(tmp, self.directory / STATE_FILE)

    @property
    def fingerprint(self) -> str:
        """Impressão digital da raiz (a que se confirma fora de banda)."""
        return fingerprint(self.root_cert)

    @property
    def chain(self) -> list[x509.Certificate]:
        """Cadeia a enviar junto de um certificado emitido: [intermédia, raiz]."""
        return [self.cert, self.root_cert]

    @property
    def organization(self) -> str:
        attrs = self.cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return attrs[0].value if attrs else "Federation"

    # emissão

    def _issue(self, csr: x509.CertificateSigningRequest, common_name: str, kind: str,
               unit: str, usage: x509.KeyUsage, extensions: list, days: int,
               now: Optional[datetime]) -> x509.Certificate:
        pub = validate_csr(csr)
        now = now or _now()
        not_after = min(now + timedelta(days=days), self.cert.not_valid_after_utc)
        if not_after <= now:
            raise CAError("A intermédia expirou; não pode emitir novos certificados.")
        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.organization),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, unit),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ])
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(self.cert.subject)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - CLOCK_SKEW).not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(usage, critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.cert.public_key()),
                           critical=False)
        )
        for ext, critical in extensions:
            builder = builder.add_extension(ext, critical=critical)
        cert = builder.sign(self.key, hashes.SHA256())
        self._state["issued"][serial_to_hex(cert.serial_number)] = {
            "kind": kind, "subject": common_name, "issued_at": _iso(now),
            "not_after": _iso(not_after),
        }
        self._save()
        return cert

    @staticmethod
    def _signature_only_usage() -> x509.KeyUsage:
        return x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False)

    def issue_server_cert(self, csr: x509.CertificateSigningRequest, common_name: str,
                          dns_names: list[str] | None = None, ip_addresses: list[str] | None = None,
                          days: int = LEAF_VALIDITY_DAYS, now: Optional[datetime] = None
                          ) -> x509.Certificate:
        """Certificado TLS de serviço (Kafka, Coordinator, Arbiter, Gateway, TLS da TSA).

        Serve de servidor e de cliente TLS (serverAuth + clientAuth): os serviços também se
        ligam uns aos outros por mTLS. Nunca passa por membro (OU=servers). SAN decidido pela CA.
        """
        sans = _build_sans(dns_names, ip_addresses)
        return self._issue(
            csr, common_name, "server", "servers", self._signature_only_usage(),
            [(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                                     ExtendedKeyUsageOID.CLIENT_AUTH]), False),
             (x509.SubjectAlternativeName(sans), False)],
            days, now)

    def issue_tsa_cert(self, csr: x509.CertificateSigningRequest, common_name: str,
                       days: int = LEAF_VALIDITY_DAYS, now: Optional[datetime] = None
                       ) -> x509.Certificate:
        """Certificado da TSA: EKU timeStamping, crítica e única (RFC 3161)."""
        return self._issue(
            csr, common_name, "tsa", "timestamping",
            x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False),
            [(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), True)],
            days, now)

    def issue_member_cert(self, csr: x509.CertificateSigningRequest, member_id: str,
                          days: int = LEAF_VALIDITY_DAYS, now: Optional[datetime] = None
                          ) -> x509.Certificate:
        """Certificado de login de um membro (mTLS com o Coordinator, o Arbiter e o Kafka).

        O CN é o member_id escolhido pelo Coordinator, nunca o do CSR, repetido no SAN como
        `urn:fed:member:<member_id>`. Serve só para login:
        não é usado para publicar (a publicação usa pk_E e credenciais de lote).
        A chave tem de ser Ed25519 (sk_login); qualquer outro tipo é recusado.
        """
        if not isinstance(member_id, str) or not _MEMBER_ID_RE.fullmatch(member_id):
            raise CAError("member_id inválido (só [A-Za-z0-9._-], 1 a 64 caracteres).")
        if not isinstance(csr.public_key(), ed25519.Ed25519PublicKey):
            raise CSRError("O certificado de login de membro exige uma chave Ed25519.")
        return self._issue(
            csr, member_id, "member", "members", self._signature_only_usage(),
            [(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False),
             # O verificador de cliente RFC 5280 exige SAN; o URI repete o member_id.
             (x509.SubjectAlternativeName([x509.UniformResourceIdentifier(_member_uri(member_id))]),
              False)],
            days, now)

    # revogação e CRL

    def issued_kind(self, serial: int) -> Optional[str]:
        """Tipo ("member", "server", "tsa", "ca-tls") de um serial emitido, ou None."""
        info = self._state["issued"].get(serial_to_hex(serial))
        return info["kind"] if info else None

    def service_claimed(self, name: str) -> bool:
        """True se já foi emitido algum certificado de serviço com este nome (TOFU)."""
        return any(info["subject"] == name and info["kind"] in ("server", "tsa")
                   for info in self._state["issued"].values())

    def is_revoked(self, serial: int) -> bool:
        return serial_to_hex(serial) in self._state["revoked"]

    def revoke(self, serial: int, reason: str = "unspecified", now: Optional[datetime] = None) -> bool:
        """Marca um certificado emitido por esta CA como revogado. Devolve False se já estava."""
        if reason not in REVOCATION_REASONS:
            raise CAError(f"Motivo desconhecido: {reason}. Válidos: {', '.join(REVOCATION_REASONS)}.")
        key = serial_to_hex(serial)
        if key not in self._state["issued"]:
            raise CAError(f"Serial {key} não foi emitido por esta CA.")
        if key in self._state["revoked"]:
            return False
        self._state["revoked"][key] = {"revoked_at": _iso(now or _now()), "reason": reason}
        self._save()
        return True

    def issue_crl(self, days: int = CRL_VALIDITY_DAYS, now: Optional[datetime] = None
                  ) -> x509.CertificateRevocationList:
        """Assina uma nova CRL com todos os revogados e cRLNumber seguinte."""
        now = now or _now()
        number = self._state["crl_number"] + 1
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.cert.subject)
            .last_update(now - CLOCK_SKEW).next_update(now + timedelta(days=days))
            .add_extension(x509.CRLNumber(number), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.cert.public_key()),
                           critical=False)
        )
        for serial_hex, info in sorted(self._state["revoked"].items()):
            entry = (
                x509.RevokedCertificateBuilder()
                .serial_number(int(serial_hex, 16))
                .revocation_date(datetime.strptime(info["revoked_at"], "%Y-%m-%dT%H:%M:%SZ"))
            )
            flag = REVOCATION_REASONS[info["reason"]]
            if flag is not None:
                entry = entry.add_extension(x509.CRLReason(flag), critical=False)
            builder = builder.add_revoked_certificate(entry.build())
        crl = builder.sign(self.key, hashes.SHA256())
        self._state["crl_number"] = number
        self._save()
        return crl

"""Testes da camada online da CA (passo 5a): TOFU dos serviços, membros via Coordinator, CRL."""

import json
import threading
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from src.ca import ca as ca_mod
from src.ca import online
from src.ca.ca import CAError, CertificateAuthority
from src.ca.online import BadRequest, CAService, Conflict, Forbidden

PW = "pw"
TABLE = {
    "coordinator": {"dns": ["coordinator.lan"], "ips": ["10.0.0.2"]},
    "arbiter": {"dns": ["arbiter.lan"]},
    "gateway": {"dns": ["gateway.lan"]},
    "kafka": {"dns": ["kafka.lan"]},
    "tsa": {"dns": ["tsa.lan"]},
}


@pytest.fixture(scope="module")
def rsa3072():
    return rsa.generate_private_key(65537, 3072)


@pytest.fixture
def ca(tmp_path):
    return CertificateAuthority.bootstrap(tmp_path / "ca", PW)


def _table(tmp_path, table=TABLE, name="services.json"):
    path = tmp_path / name
    path.write_text(json.dumps(table))
    return path


@pytest.fixture
def svc(ca, tmp_path):
    return CAService(ca, online.load_services(_table(tmp_path)))


def _csr_pem(key=None, cn="o-que-o-cliente-quiser"):
    _, csr = ca_mod.generate_csr(cn, key)
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def _cert(pem):
    return x509.load_pem_x509_certificate(pem.encode())


def _claim(svc, name):
    """Serviço obtém o seu certificado (TOFU) e devolve-o, para ser usado como cliente TLS."""
    return _cert(svc.request_service_certificate(name, _csr_pem())["certificate"])


def _member_csr():
    return _csr_pem(ed25519.Ed25519PrivateKey.generate())


# --- Tabela de serviços ---

def test_load_services(tmp_path):
    services = online.load_services(_table(tmp_path))
    assert set(services) == set(TABLE)
    assert services["coordinator"] == online.ServiceSpec(("coordinator.lan",), ("10.0.0.2",))


@pytest.mark.parametrize("bad", [
    {"desconhecido": {"dns": ["x"]}},            # nome fora da lista
    {"gateway": {}},                             # sem SAN
    {"gateway": {"dns": [], "ips": []}},
    {"gateway": {"ips": ["não-é-ip"]}},
    {"gateway": {"dns": ["x"], "cn": "outro"}},  # chave extra
    {"gateway": {"dns": "gateway.lan"}},         # não é lista
    ["gateway"],                                 # não é objeto
])
def test_load_services_rejects(tmp_path, bad):
    with pytest.raises(CAError):
        online.load_services(_table(tmp_path, bad))


def test_load_services_unreadable(tmp_path):
    (tmp_path / "x.json").write_text("{lixo")
    for path in (tmp_path / "x.json", tmp_path / "nao-existe.json"):
        with pytest.raises(CAError):
            online.load_services(path)


# --- TOFU dos serviços ---

def test_service_certificate_from_table(svc, ca):
    out = svc.request_service_certificate("coordinator", _csr_pem(cn="evil"))
    cert = _cert(out["certificate"])
    subject = cert.subject
    assert subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "coordinator"
    assert subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)[0].value == "servers"
    eku = list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    assert eku == [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
    chain = x509.load_pem_x509_certificates(out["chain"].encode())
    assert chain == [ca.cert, ca.root_cert]
    assert out["fingerprint"] == ca_mod.fingerprint(cert)
    for host in ("coordinator.lan", "10.0.0.2"):  # SAN vem da tabela
        ca_mod.verify_server_certificate(cert, ca.root_cert, chain[:1], host)
    with pytest.raises(CAError):
        ca_mod.verify_server_certificate(cert, ca.root_cert, chain[:1], "evil")


def test_service_tofu_only_once(svc, ca):
    svc.request_service_certificate("gateway", _csr_pem())
    issued = dict(ca._state["issued"])
    with pytest.raises(Conflict):
        svc.request_service_certificate("gateway", _csr_pem())  # outra chave: recusado
    assert ca._state["issued"] == issued


def test_service_tofu_is_race_free(svc):
    results = []

    def attempt():
        try:
            svc.request_service_certificate("kafka", _csr_pem())
            results.append("ok")
        except Conflict:
            results.append("conflict")

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == ["conflict"] * 7 + ["ok"]


def test_service_not_in_table(ca, tmp_path):
    table = {k: v for k, v in TABLE.items() if k != "arbiter"}
    svc = CAService(ca, online.load_services(_table(tmp_path, table, "t2.json")))
    for name in ("arbiter", "ca", "membro-1"):
        with pytest.raises(Forbidden):
            svc.request_service_certificate(name, _csr_pem())


def test_service_bad_csr(svc, ca):
    _, csr = ca_mod.generate_csr("x")
    der = bytearray(csr.public_bytes(serialization.Encoding.DER))
    der[-1] ^= 0xFF
    tampered = x509.load_der_x509_csr(bytes(der)).public_bytes(serialization.Encoding.PEM).decode()
    weak = _csr_pem(rsa.generate_private_key(65537, 2048))
    for bad in ("", "lixo", "x" * 10000, None, tampered, weak):
        with pytest.raises(BadRequest):
            svc.request_service_certificate("gateway", bad)
    assert not ca.service_claimed("gateway")  # nenhum pedido falhado toma o nome
    with pytest.raises(BadRequest):
        svc.request_service_certificate("gateway", _csr_pem(), tls_csr_pem=_csr_pem())


def test_tsa_gets_two_certificates(svc, ca, rsa3072):
    out = svc.request_service_certificate("tsa", _csr_pem(rsa3072), tls_csr_pem=_csr_pem())
    tsa = _cert(out["tsa_certificate"])
    tls = _cert(out["certificate"])
    eku = tsa.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert eku.critical and list(eku.value) == [ExtendedKeyUsageOID.TIME_STAMPING]
    tsa.verify_directly_issued_by(ca.cert)
    ca_mod.verify_server_certificate(tls, ca.root_cert, [ca.cert], "tsa.lan")
    with pytest.raises(Conflict):
        svc.request_service_certificate("tsa", _csr_pem(rsa3072), tls_csr_pem=_csr_pem())


def test_tsa_request_validated_before_issuing(svc, ca, rsa3072):
    for csr, tls in ((_csr_pem(rsa3072), None),                      # falta o TLS
                     (_csr_pem(), _csr_pem()),                       # carimbos com ECDSA
                     (_csr_pem(rsa.generate_private_key(65537, 2048)), _csr_pem()),
                     (_csr_pem(rsa3072), "lixo")):                   # TLS ilegível
        with pytest.raises(BadRequest):
            svc.request_service_certificate("tsa", csr, tls_csr_pem=tls)
    assert not ca.service_claimed("tsa")
    svc.request_service_certificate("tsa", _csr_pem(rsa3072), tls_csr_pem=_csr_pem())


# --- Membros (só o Coordinator) ---

def test_member_certificate_via_coordinator(svc, ca):
    coordinator = _claim(svc, "coordinator")
    out = svc.issue_member_certificate(coordinator, "membro-7", _member_csr())
    cert = _cert(out["certificate"])
    assert ca_mod.verify_member_certificate(cert, ca.root_cert, [ca.cert]) == "membro-7"
    assert out["serial"] == ca_mod.serial_to_hex(cert.serial_number)
    assert x509.load_pem_x509_certificates(out["chain"].encode()) == [ca.cert, ca.root_cert]


def test_member_certificate_forbidden_for_others(svc, ca, tmp_path):
    gateway = _claim(svc, "gateway")
    coordinator = _claim(svc, "coordinator")
    member = _cert(svc.issue_member_certificate(coordinator, "m1", _member_csr())["certificate"])
    other_ca = CertificateAuthority.bootstrap(tmp_path / "other", PW)
    other_svc = CAService(other_ca, online.load_services(_table(tmp_path, name="o.json")))
    foreign_coordinator = _claim(other_svc, "coordinator")  # mesmo nome, outra CA
    ca_tls = _cert((ca.directory / ca_mod.TLS_CERT_FILE).read_text())
    for peer in (None, gateway, member, foreign_coordinator, ca_tls):
        with pytest.raises(Forbidden):
            svc.issue_member_certificate(peer, "m2", _member_csr())


def test_revoked_coordinator_forbidden(svc, ca):
    coordinator = _claim(svc, "coordinator")
    ca.revoke(coordinator.serial_number, "key_compromise")
    with pytest.raises(Forbidden):
        svc.issue_member_certificate(coordinator, "m1", _member_csr())


def test_member_certificate_bad_requests(svc):
    coordinator = _claim(svc, "coordinator")
    for member_id, csr in (("m 1", _member_csr()),                          # member_id inválido
                           ("m1", _csr_pem(ec.generate_private_key(ec.SECP256R1()))),  # não Ed25519
                           ("m1", "lixo")):
        with pytest.raises(BadRequest):
            svc.issue_member_certificate(coordinator, member_id, csr)


# --- Revogação ---

def test_revoke_member_returns_new_crl(svc, ca):
    coordinator = _claim(svc, "coordinator")
    out = svc.issue_member_certificate(coordinator, "m1", _member_csr())
    pem = svc.revoke_member(coordinator, out["serial"], "affiliation_changed")
    crl = ca_mod.verify_crl(x509.load_pem_x509_crl(pem.encode()), ca.root_cert, ca.cert)
    assert ca_mod.crl_contains(crl, int(out["serial"], 16))
    assert (ca.directory / online.CRL_FILE).read_text() == pem


def test_revoke_rules(svc, ca):
    coordinator = _claim(svc, "coordinator")
    arbiter = _claim(svc, "arbiter")
    serial = svc.issue_member_certificate(coordinator, "m1", _member_csr())["serial"]
    with pytest.raises(Forbidden):
        svc.revoke_member(arbiter, serial)                       # só o Coordinator
    with pytest.raises(Forbidden):                               # serviços não se revogam por aqui
        svc.revoke_member(coordinator, ca_mod.serial_to_hex(arbiter.serial_number))
    for bad in ("zz", "", "1234"):
        with pytest.raises(BadRequest):
            svc.revoke_member(coordinator, bad)
    with pytest.raises(BadRequest):
        svc.revoke_member(coordinator, serial, "porque-sim")
    assert not ca.is_revoked(int(serial, 16))


# --- CRL ---

def test_crl_readers(svc, ca):
    coordinator = _claim(svc, "coordinator")
    member = _cert(svc.issue_member_certificate(coordinator, "m1", _member_csr())["certificate"])
    for name in ("arbiter", "kafka"):
        pem = svc.current_crl(_claim(svc, name))
        ca_mod.verify_crl(x509.load_pem_x509_crl(pem.encode()), ca.root_cert, ca.cert)
    svc.current_crl(coordinator)
    for peer in (None, _claim(svc, "gateway"), member):  # nunca membros
        with pytest.raises(Forbidden):
            svc.current_crl(peer)


def test_crl_cached_and_renewed_at_half_life(svc, ca, tmp_path):
    arbiter = _claim(svc, "arbiter")
    first = x509.load_pem_x509_crl(svc.current_crl(arbiter).encode())
    again = x509.load_pem_x509_crl(svc.current_crl(arbiter).encode())
    assert ca_mod.crl_number(again) == ca_mod.crl_number(first)  # reutilizada

    # Outra instância (reinício) lê a mesma CRL do disco.
    restarted = CAService(CertificateAuthority.bootstrap(tmp_path / "ca", PW), svc.services)
    assert ca_mod.crl_number(x509.load_pem_x509_crl(restarted.current_crl(arbiter).encode())) \
        == ca_mod.crl_number(first)

    half = first.last_update_utc + (first.next_update_utc - first.last_update_utc) / 2
    later = x509.load_pem_x509_crl(svc.current_crl(arbiter, now=half + timedelta(seconds=1)).encode())
    assert ca_mod.crl_number(later) == ca_mod.crl_number(first) + 1


def test_corrupted_crl_file_is_replaced(svc, ca):
    arbiter = _claim(svc, "arbiter")
    (ca.directory / online.CRL_FILE).write_text("lixo")
    pem = svc.current_crl(arbiter)
    ca_mod.verify_crl(x509.load_pem_x509_crl(pem.encode()), ca.root_cert, ca.cert)

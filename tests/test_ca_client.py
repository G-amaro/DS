"""Testes do cliente da CA: 1.ª execução dos serviços (TOFU) e pedidos assinados do Coordinator."""

import json
import shutil
import stat
import tempfile
import threading
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from src.ca import ca as ca_mod
from src.ca import client, policy, protocol
from src.ca.ca import CertificateAuthority
from src.ca.client import CAClient, CARequestError, ClientError
from src.ca.policy import CAPolicy
from src.ca.service import CAUnixServer
from src.tsa import tsa as tsa_mod

PW = "pw"
TABLE = {name: {"dns": [f"{name}.lan"]} for name in ("coordinator", "arbiter", "gateway", "tsa")}


# --- Auxiliares ---

@pytest.fixture
def short_dir():
    d = Path(tempfile.mkdtemp(prefix="fcc-", dir="/tmp"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _make_ca(directory, table_dir):
    ca = CertificateAuthority.bootstrap(directory, PW)
    table_dir.mkdir(parents=True, exist_ok=True)
    path = table_dir / "services.json"
    path.write_text(json.dumps(TABLE))
    return ca, CAPolicy(ca, policy.load_services(path))


@pytest.fixture
def ca_and_policy(tmp_path):
    return _make_ca(tmp_path / "ca", tmp_path)


@pytest.fixture
def ca(ca_and_policy):
    return ca_and_policy[0]


@pytest.fixture
def sock(ca_and_policy, short_dir):
    server = CAUnixServer(short_dir / "ca.sock", ca_and_policy[1])
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    yield server.path
    server.shutdown()
    server.server_close()
    thread.join(5)


def _folder(tmp_path, ca, name):
    """Pasta do serviço com a raiz copiada fora de banda."""
    folder = tmp_path / "pki" / name
    folder.mkdir(parents=True)
    (folder / client.ROOT_FILE).write_bytes(ca.root_cert.public_bytes(serialization.Encoding.PEM))
    return folder


def _obtain(tmp_path, ca, sock, name):
    return client.obtain_service_certificate(name, _folder(tmp_path, ca, name), sock, PW)


def _member_csr(key=None):
    return ca_mod.generate_csr("membro", key or ed25519.Ed25519PrivateKey.generate())[1]


def _fake_call(monkeypatch, response):
    monkeypatch.setattr(client.protocol, "call", lambda *a, **k: response)


# --- Primeira execução de um serviço ---

def test_obtain_creates_files_and_verifies(tmp_path, ca, sock):
    folder = _folder(tmp_path, ca, "coordinator")
    ident = client.obtain_service_certificate("coordinator", folder, sock, PW)
    assert ca_mod.verify_service_certificate(ident.cert, ca.root_cert, [ca.cert], {"coordinator"}) == "coordinator"
    assert ident.chain == (ca.cert, ca.root_cert) and ident.root == ca.root_cert
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    key_path = folder / client.KEY_FILE
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert b"ENCRYPTED" in key_path.read_bytes()
    assert isinstance(ident.key, ec.EllipticCurvePrivateKey)
    assert x509.load_pem_x509_certificate((folder / client.CERT_FILE).read_bytes()) == ident.cert
    assert x509.load_pem_x509_certificates((folder / client.CHAIN_FILE).read_bytes()) == [ca.cert, ca.root_cert]


def test_obtain_is_idempotent_without_contacting_ca(tmp_path, ca, sock):
    folder = _folder(tmp_path, ca, "arbiter")
    first = client.obtain_service_certificate("arbiter", folder, sock, PW)
    again = client.obtain_service_certificate("arbiter", folder, "/nao/existe.sock", PW)
    assert again.cert == first.cert
    loaded = client.load_service_identity("arbiter", folder, PW)
    assert loaded.fingerprint == first.fingerprint


def test_root_must_be_copied_out_of_band(tmp_path, ca, sock):
    folder = tmp_path / "pki" / "gateway"
    folder.mkdir(parents=True)
    with pytest.raises(ClientError, match="fora de banda"):
        client.obtain_service_certificate("gateway", folder, sock, PW)
    assert list(folder.iterdir()) == []  # nada criado, nada pedido
    (folder / client.ROOT_FILE).write_bytes(ca.cert.public_bytes(serialization.Encoding.PEM))
    with pytest.raises(ClientError):  # a intermédia não é uma raiz
        client.obtain_service_certificate("gateway", folder, sock, PW)


def test_other_root_rejects_response_and_writes_no_certificate(tmp_path, ca, sock):
    other, _ = _make_ca(tmp_path / "outra", tmp_path / "pki")
    folder = _folder(tmp_path, other, "gateway")  # raiz de outra CA na pasta
    with pytest.raises(ClientError, match="raiz local"):
        client.obtain_service_certificate("gateway", folder, sock, PW)
    assert not (folder / client.CERT_FILE).exists()


def test_tofu_conflict(tmp_path, ca, sock):
    _obtain(tmp_path, ca, sock, "gateway")
    folder = tmp_path / "intruso"
    folder.mkdir()
    (folder / client.ROOT_FILE).write_bytes(ca.root_cert.public_bytes(serialization.Encoding.PEM))
    with pytest.raises(CARequestError) as err:
        client.obtain_service_certificate("gateway", folder, sock, PW)
    assert err.value.status == 409
    assert (folder / client.KEY_FILE).exists() and not (folder / client.CERT_FILE).exists()


def test_interrupted_run_reuses_key(tmp_path, ca, sock):
    folder = _folder(tmp_path, ca, "gateway")
    key = ec.generate_private_key(ec.SECP256R1())
    ca_mod._write_key(folder / client.KEY_FILE, key, PW)  # chave escrita, certificado nunca recebido
    ident = client.obtain_service_certificate("gateway", folder, sock, PW)
    assert ca_mod._key_matches(key, ident.cert)


def test_wrong_passphrase(tmp_path, ca, sock):
    folder = _folder(tmp_path, ca, "gateway")
    client.obtain_service_certificate("gateway", folder, sock, PW)
    with pytest.raises(ClientError):
        client.load_service_identity("gateway", folder, "errada")
    with pytest.raises(ClientError):
        client.obtain_service_certificate("gateway", folder, sock, "errada")


def test_bad_arguments(tmp_path, ca, sock):
    folder = _folder(tmp_path, ca, "gateway")
    with pytest.raises(ClientError):
        client.obtain_service_certificate("ca", folder, sock, PW)
    with pytest.raises(ClientError):
        client.obtain_service_certificate("gateway", folder, sock, "")
    with pytest.raises(ClientError, match="falar com a CA"):
        client.obtain_service_certificate("gateway", folder, "/tmp/nao-existe.sock", PW)


def test_load_detects_tampered_files(tmp_path, ca, sock):
    folder = _folder(tmp_path, ca, "coordinator")
    client.obtain_service_certificate("coordinator", folder, sock, PW)
    other = _obtain(tmp_path, ca, sock, "arbiter")
    original = (folder / client.CERT_FILE).read_bytes()
    (folder / client.CERT_FILE).write_bytes(other.cert.public_bytes(serialization.Encoding.PEM))
    with pytest.raises(ClientError, match="não corresponde à chave"):
        client.load_service_identity("coordinator", folder, PW)
    (folder / client.CERT_FILE).write_bytes(original)
    (folder / client.CHAIN_FILE).write_bytes(ca.root_cert.public_bytes(serialization.Encoding.PEM))
    with pytest.raises(ClientError):
        client.load_service_identity("coordinator", folder, PW)
    (folder / client.CHAIN_FILE).unlink()
    with pytest.raises(ClientError, match="Falta"):
        client.load_service_identity("coordinator", folder, PW)


def test_expired_certificate_detected_on_load(tmp_path, ca, sock):
    folder = _folder(tmp_path, ca, "gateway")
    ident = client.obtain_service_certificate("gateway", folder, sock, PW)
    with pytest.raises(ClientError):
        client.load_service_identity("gateway", folder, PW,
                                     now=ident.cert.not_valid_after_utc + timedelta(days=1))


@pytest.mark.parametrize("change", ["fingerprint", "certificate", "chain", "status", "name"])
def test_forged_responses_rejected(tmp_path, ca, ca_and_policy, monkeypatch, change):
    svc = ca_and_policy[1]
    folder = _folder(tmp_path, ca, "arbiter")
    key = ec.generate_private_key(ec.SECP256R1())
    ca_mod._write_key(folder / client.KEY_FILE, key, PW)
    _, csr = ca_mod.generate_csr("arbiter", key)
    pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    good = svc.request_service_certificate("arbiter", pem)
    other_key = ec.generate_private_key(ec.SECP256R1())
    response = {"status": 200, **good}
    if change == "fingerprint":
        response["fingerprint"] = "0" * 64
    elif change == "certificate":   # certificado de outra chave
        other = svc.request_service_certificate(
            "gateway", ca_mod.generate_csr("x", other_key)[1].public_bytes(serialization.Encoding.PEM).decode())
        response.update(certificate=other["certificate"], fingerprint=other["fingerprint"])
    elif change == "chain":
        response["chain"] = good["chain"].split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
    elif change == "status":
        response = {"status": 403, "error": "não"}
    elif change == "name":          # certificado válido da chave certa, mas com o nome de outro serviço
        cert = ca.issue_server_cert(csr, "gateway", ["gateway.lan"])
        response.update(certificate=cert.public_bytes(serialization.Encoding.PEM).decode(),
                        fingerprint=ca_mod.fingerprint(cert))
    _fake_call(monkeypatch, response)
    with pytest.raises(ClientError):
        client.obtain_service_certificate("arbiter", folder, "/tmp/x.sock", PW)
    assert not (folder / client.CERT_FILE).exists()


# --- TSA ---

def test_tsa_obtains_timestamping_certificate(tmp_path, ca, sock):
    folder = _folder(tmp_path, ca, "tsa")
    ident = client.obtain_service_certificate("tsa", folder, sock, PW)
    assert isinstance(ident.key, rsa.RSAPrivateKey) and ident.key.key_size == 3072
    assert client.load_service_identity("tsa", folder, PW).cert == ident.cert


@pytest.mark.skipif(not tsa_mod.openssl_available(), reason="precisa de OpenSSL >= 3")
def test_tsa_files_work_with_timestamp_authority(tmp_path, ca, sock):
    folder = _folder(tmp_path, ca, "tsa")
    client.obtain_service_certificate("tsa", folder, sock, PW)
    tsa = tsa_mod.TimestampAuthority(folder / client.KEY_FILE, folder / client.CERT_FILE,
                                     folder / "state", chain_path=folder / client.CHAIN_FILE,
                                     passphrase=PW)
    digest = bytes(32)
    req = tsa_mod.create_request(digest)
    token = tsa_mod.token_from_response(tsa.stamp(req.der))
    assert tsa_mod.verify_token(token, ca.root_cert, digest, nonce=req.nonce).imprint == digest


def test_tsa_certificate_checks(tmp_path, ca):
    key = rsa.generate_private_key(65537, 3072)
    _, csr = ca_mod.generate_csr("tsa", key)
    cert = ca.issue_tsa_cert(csr, "tsa")
    client._verify_tsa_certificate(cert, ca.cert, ca.root_cert, None)
    server = ca.issue_server_cert(csr, "tsa", ["tsa.lan"])          # sem timeStamping
    with pytest.raises(ClientError):
        client._verify_tsa_certificate(server, ca.cert, ca.root_cert, None)
    other, _ = _make_ca(tmp_path / "outra", tmp_path)
    with pytest.raises(ClientError):
        client._verify_tsa_certificate(cert, other.cert, other.root_cert, None)
    with pytest.raises(ClientError):
        client._verify_tsa_certificate(cert, ca.cert, ca.root_cert, cert.not_valid_after_utc + timedelta(days=1))


# --- Pedidos assinados do Coordinator ---

@pytest.fixture
def coordinator(tmp_path, ca, sock):
    return CAClient(sock, _obtain(tmp_path, ca, sock, "coordinator"))


def test_health(coordinator):
    assert coordinator.health()


def test_issue_member_certificate(coordinator, ca):
    key = ed25519.Ed25519PrivateKey.generate()
    cert, chain = coordinator.issue_member_certificate("m-1", _member_csr(key))
    assert ca_mod.verify_member_certificate(cert, ca.root_cert, [ca.cert]) == "m-1"
    assert ca_mod._key_matches(key, cert) and chain == (ca.cert, ca.root_cert)


def test_member_rules_enforced_by_ca(coordinator, tmp_path, ca, sock):
    with pytest.raises(CARequestError) as err:   # membro só com Ed25519
        coordinator.issue_member_certificate("m-1", ca_mod.generate_csr("x")[1])
    assert err.value.status == 400
    arbiter = CAClient(sock, _obtain(tmp_path, ca, sock, "arbiter"))
    with pytest.raises(CARequestError) as err:   # só o Coordinator
        arbiter.issue_member_certificate("m-1", _member_csr())
    assert err.value.status == 403
    with pytest.raises(CARequestError):
        arbiter.current_crl()


def test_tsa_identity_cannot_sign_requests(tmp_path, ca, sock):
    tsa = CAClient(sock, _obtain(tmp_path, ca, sock, "tsa"))
    with pytest.raises(ClientError, match="ECDSA"):
        tsa.current_crl()


def test_revoke_and_crl(coordinator, ca):
    cert, _ = coordinator.issue_member_certificate("m-1", _member_csr())
    crl = coordinator.revoke_member(cert.serial_number, "key_compromise")
    assert ca_mod.crl_contains(crl, cert.serial_number)
    number = ca_mod.crl_number(crl)
    again = coordinator.current_crl(not_older_than=number)        # a mesma é aceite
    assert ca_mod.crl_number(again) == number
    with pytest.raises(ClientError, match="mais antiga"):
        coordinator.current_crl(not_older_than=number + 1)
    again = coordinator.revoke_member(cert.serial_number)          # repetir não faz mal
    assert ca_mod.crl_contains(again, cert.serial_number)


def test_expired_crl_rejected(coordinator):
    crl = coordinator.current_crl()
    with pytest.raises(ClientError, match="CRL inválida"):
        coordinator.current_crl(now=crl.next_update_utc + timedelta(seconds=1))


def test_forged_member_and_crl_responses(coordinator, tmp_path, ca, monkeypatch):
    other, _ = _make_ca(tmp_path / "outra", tmp_path / "o")
    key = ed25519.Ed25519PrivateKey.generate()
    csr = _member_csr(key)
    chain = "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in ca.chain)

    def answer(cert):
        return {"status": 200, "certificate": cert.public_bytes(serialization.Encoding.PEM).decode(),
                "chain": chain, "serial": ca_mod.serial_to_hex(cert.serial_number)}

    for forged in (ca.issue_member_cert(csr, "m-2"),                 # outro member_id
                   ca.issue_member_cert(_member_csr(), "m-1"),       # outra chave
                   other.issue_member_cert(csr, "m-1")):             # outra CA
        _fake_call(monkeypatch, answer(forged))
        with pytest.raises(ClientError):
            coordinator.issue_member_certificate("m-1", csr)

    foreign_crl = other.issue_crl().public_bytes(serialization.Encoding.PEM).decode()
    _fake_call(monkeypatch, {"status": 200, "crl": foreign_crl})
    with pytest.raises(ClientError):
        coordinator.current_crl()
    _fake_call(monkeypatch, {"status": 200, "crl": ca.issue_crl().public_bytes(serialization.Encoding.PEM).decode()})
    with pytest.raises(ClientError, match="não contém"):                  # CRL sem o serial
        coordinator.revoke_member(12345)

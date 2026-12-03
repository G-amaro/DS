"""Testes do servidor local da CA (socket Unix) e do protocolo de pedidos assinados."""

import base64
import json
import shutil
import socket
import stat
import struct
import tempfile
import threading
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from src.ca import ca as ca_mod
from src.ca import policy, protocol, service
from src.ca.ca import CAError, CertificateAuthority
from src.ca.policy import CAPolicy
from src.ca.protocol import AuthError, ProtocolError
from src.ca.service import CAUnixServer, ReplayGuard, handle_request

PW = "pw"
TABLE = {
    "coordinator": {"dns": ["coordinator.lan"]},
    "arbiter": {"dns": ["arbiter.lan"]},
    "gateway": {"dns": ["gateway.lan"]},
    "tsa": {"dns": ["tsa.lan"]},
}


# --- Auxiliares ---

@pytest.fixture
def ca(tmp_path):
    return CertificateAuthority.bootstrap(tmp_path / "ca", PW)


@pytest.fixture
def svc(ca, tmp_path):
    path = tmp_path / "services.json"
    path.write_text(json.dumps(TABLE))
    return CAPolicy(ca, policy.load_services(path))


@pytest.fixture
def short_dir():
    """Pasta com caminho curto: o caminho de um socket Unix tem de caber em ~100 bytes."""
    d = Path(tempfile.mkdtemp(prefix="fca-", dir="/tmp"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _pem_csr(key=None, cn="qualquer"):
    _, csr = ca_mod.generate_csr(cn, key)
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def _cert(pem):
    return x509.load_pem_x509_certificate(pem.encode())


def _claim(svc, name, key=None):
    """Serviço obtém o seu certificado (TOFU); devolve (chave privada, certificado)."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    out = svc.request_service_certificate(name, _pem_csr(key))
    return key, _cert(out["certificate"])


def _member_csr():
    return _pem_csr(ed25519.Ed25519PrivateKey.generate(), "membro")


def _signed(op, params, ident, now=None):
    key, cert = ident
    return protocol.build_request(op, params, private_key=key, certificate=cert, now=now)


def _handle(svc, request, guard=None, now=None):
    return handle_request(svc, guard or ReplayGuard(), request, now=now)


@pytest.fixture
def server(svc, short_dir):
    srv = CAUnixServer(short_dir / "ca.sock", svc, io_timeout=2.0, deadline=3.0)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()
    thread.join(5)


def _raw(path, data, timeout=5.0):
    """Envia bytes à mão e devolve a resposta (ou None se a ligação fechar sem resposta)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(path))
        try:
            s.sendall(data)  # a CA pode já ter fechado (limite de ligações)
            return protocol.read_message(s)
        except (ProtocolError, OSError):
            return None


# --- Protocolo: bytes assinados e assinaturas ---

def test_signed_bytes_domain_and_injective():
    a = protocol.signed_bytes("op", {"a": "bc"}, 1, "0" * 32)
    b = protocol.signed_bytes("op", {"ab": "c"}, 1, "0" * 32)
    assert a.startswith(b"FED-CAREQ-v1") and a != b
    assert protocol.signed_bytes("op", {"b": "1", "a": "2"}, 1, "0" * 32) == \
        protocol.signed_bytes("op", {"a": "2", "b": "1"}, 1, "0" * 32)  # ordem não importa
    assert protocol.signed_bytes("op", {}, 1, "0" * 32) != protocol.signed_bytes("op", {}, 11, "0" * 32)


@pytest.mark.parametrize("make_key", [
    lambda: ec.generate_private_key(ec.SECP256R1()),
    lambda: ec.generate_private_key(ec.SECP384R1()),
    lambda: ed25519.Ed25519PrivateKey.generate(),
])
def test_sign_and_verify_roundtrip(svc, make_key):
    ident = _claim(svc, "coordinator", make_key())
    req = _signed("crl", {}, ident)
    op, params, auth = protocol.parse_request(req)
    assert protocol.verify_request(op, params, auth).serial_number == ident[1].serial_number
    assert len(auth["nonce"]) == 32


def test_rsa_keys_do_not_sign_requests(svc):
    key = rsa.generate_private_key(65537, 3072)
    _, cert = _claim(svc, "coordinator", key)
    with pytest.raises(AuthError):
        protocol.build_request("crl", {}, private_key=key, certificate=cert)


def test_build_request_needs_key_and_certificate(svc):
    key, cert = _claim(svc, "coordinator")
    with pytest.raises(ValueError):
        protocol.build_request("crl", {}, private_key=key)
    with pytest.raises(ValueError):
        protocol.build_request("crl", {}, certificate=cert)


def test_tampered_request_fails(svc):
    ident = _claim(svc, "coordinator")
    for change in (
        lambda r: r["params"].update(member_id="outro"),
        lambda r: r.update(op="revoke"),
        lambda r: r["auth"].update(timestamp=r["auth"]["timestamp"] + 1),
        lambda r: r["auth"].update(nonce="f" * 32),
    ):
        req = _signed("member_certificate", {"member_id": "m1", "csr": _member_csr()}, ident)
        change(req)
        op, params, auth = protocol.parse_request(req)
        with pytest.raises(AuthError):
            protocol.verify_request(op, params, auth)


def test_signature_with_other_key_fails(svc):
    _, cert = _claim(svc, "coordinator")
    other = ec.generate_private_key(ec.SECP256R1())
    req = protocol.build_request("crl", {}, private_key=other, certificate=cert)
    with pytest.raises(AuthError):
        protocol.verify_request(*protocol.parse_request(req))


@pytest.mark.parametrize("bad", [
    [], "x", {"op": 1}, {"op": ""}, {"op": "health", "extra": 1},
    {"op": "health", "params": []}, {"op": "health", "params": {"a": 1}},
    {"op": "crl", "params": {}, "auth": {}},
    {"op": "crl", "params": {}, "auth": {"certificate": "", "timestamp": "1", "nonce": "0" * 32, "signature": ""}},
    {"op": "crl", "params": {}, "auth": {"certificate": "", "timestamp": True, "nonce": "0" * 32, "signature": ""}},
    {"op": "crl", "params": {}, "auth": {"certificate": "", "timestamp": -1, "nonce": "0" * 32, "signature": ""}},
    {"op": "crl", "params": {}, "auth": {"certificate": "", "timestamp": 1, "nonce": "A" * 32, "signature": ""}},
    {"op": "crl", "params": {}, "auth": {"certificate": 1, "timestamp": 1, "nonce": "0" * 32, "signature": ""}},
])
def test_parse_request_rejects(bad):
    with pytest.raises(ProtocolError):
        protocol.parse_request(bad)


def test_verify_request_rejects_bad_certificate_and_base64(svc):
    ident = _claim(svc, "coordinator")
    req = _signed("crl", {}, ident)
    req["auth"]["signature"] = "@@@"
    with pytest.raises(ProtocolError):
        protocol.verify_request(*protocol.parse_request(req))
    req = _signed("crl", {}, ident)
    req["auth"]["certificate"] = "lixo"
    with pytest.raises(ProtocolError):
        protocol.verify_request(*protocol.parse_request(req))
    req["auth"]["certificate"] = "x" * (protocol.MAX_CERT_LEN + 1)
    with pytest.raises(ProtocolError):
        protocol.verify_request(*protocol.parse_request(req))


# --- Protocolo: mensagens ---

def _pair_read(data):
    a, b = socket.socketpair()
    with a, b:
        a.sendall(data)
        a.shutdown(socket.SHUT_WR)
        return protocol.read_message(b)


def test_message_roundtrip():
    assert _pair_read(protocol.encode_message({"op": "health", "x": "é"})) == {"op": "health", "x": "é"}


@pytest.mark.parametrize("data", [
    struct.pack(">I", 0),                                   # vazio
    struct.pack(">I", protocol.MAX_MESSAGE + 1),            # demasiado grande
    struct.pack(">I", 10) + b"{}",                          # truncado
    b"\x00\x00",                                            # cabeçalho incompleto
    struct.pack(">I", 3) + b"[1]",                          # não é objeto
    struct.pack(">I", 3) + b"{x}",                          # JSON inválido
    struct.pack(">I", 2) + b"\xff\xfe",                     # não é UTF-8
    struct.pack(">I", 15) + b'{"a":1,"a":2}  ',             # campo repetido
])
def test_bad_messages(data):
    with pytest.raises(ProtocolError):
        _pair_read(data)


def test_encode_refuses_oversized():
    with pytest.raises(ProtocolError):
        protocol.encode_message({"x": "a" * protocol.MAX_MESSAGE})


# --- Pedidos (sem socket) ---

def test_health(svc):
    assert _handle(svc, {"op": "health"}) == {"status": 200, "state": "ok"}


def test_service_tofu(svc, ca):
    req = protocol.build_request("service_certificate", {"name": "gateway", "csr": _pem_csr()})
    out = _handle(svc, req)
    assert out["status"] == 200 and ca_mod.fingerprint(_cert(out["certificate"])) == out["fingerprint"]
    assert _handle(svc, req)["status"] == 409
    assert _handle(svc, protocol.build_request(
        "service_certificate", {"name": "ca", "csr": _pem_csr()}))["status"] == 403
    assert _handle(svc, protocol.build_request(
        "service_certificate", {"name": "arbiter", "csr": "lixo"}))["status"] == 400


def test_tsa_single_csr(svc):
    rsa_key = rsa.generate_private_key(65537, 3072)
    out = _handle(svc, protocol.build_request(
        "service_certificate", {"name": "tsa", "csr": _pem_csr(rsa_key)}))
    assert out["status"] == 200 and "tsa_certificate" not in out
    old = _handle(svc, protocol.build_request(   # o segundo CSR (TLS) deixou de existir
        "service_certificate", {"name": "gateway", "csr": _pem_csr(), "tls_csr": _pem_csr()}))
    assert old["status"] == 400


def test_service_request_must_not_be_signed(svc):
    ident = _claim(svc, "coordinator")
    req = _signed("service_certificate", {"name": "gateway", "csr": _pem_csr()}, ident)
    assert _handle(svc, req)["status"] == 400


def test_member_certificate_flow(svc, ca):
    coordinator = _claim(svc, "coordinator")
    out = _handle(svc, _signed("member_certificate", {"member_id": "m1", "csr": _member_csr()}, coordinator))
    assert out["status"] == 200
    cert = _cert(out["certificate"])
    ca_mod.verify_member_certificate(cert, ca.root_cert, [ca.cert])
    assert out["serial"] == ca_mod.serial_to_hex(cert.serial_number)


def test_member_certificate_rules(svc):
    coordinator = _claim(svc, "coordinator")
    arbiter = _claim(svc, "arbiter")
    params = {"member_id": "m1", "csr": _member_csr()}
    assert _handle(svc, protocol.build_request("member_certificate", params))["status"] == 403  # sem assinatura
    assert _handle(svc, _signed("member_certificate", params, arbiter))["status"] == 403         # não é o Coordinator
    assert _handle(svc, _signed("member_certificate", {"member_id": "m1", "csr": _pem_csr()},
                                coordinator))["status"] == 400                                   # membro só Ed25519


def test_certificate_from_other_ca_refused(svc, tmp_path):
    other_ca = CertificateAuthority.bootstrap(tmp_path / "outra", PW)
    other_svc = CAPolicy(other_ca, svc.services)
    fake = _claim(other_svc, "coordinator")
    out = _handle(svc, _signed("member_certificate", {"member_id": "m1", "csr": _member_csr()}, fake))
    assert out["status"] == 403


def test_revoked_coordinator_refused(svc, ca):
    coordinator = _claim(svc, "coordinator")
    ca.revoke(coordinator[1].serial_number)
    out = _handle(svc, _signed("crl", {}, coordinator))
    assert out["status"] == 403 and "revogado" in out["error"]


def test_revoke_and_crl(svc, ca):
    coordinator = _claim(svc, "coordinator")
    serial = _handle(svc, _signed("member_certificate", {"member_id": "m1", "csr": _member_csr()},
                                  coordinator))["serial"]
    out = _handle(svc, _signed("revoke", {"serial": serial, "reason": "key_compromise"}, coordinator))
    assert out["status"] == 200
    crl = ca_mod.verify_crl(x509.load_pem_x509_crl(out["crl"].encode()), ca.root_cert, ca.cert)
    assert ca_mod.crl_contains(crl, int(serial, 16))
    again = _handle(svc, _signed("crl", {}, coordinator))
    assert again["status"] == 200 and again["crl"] == out["crl"]


def test_crl_only_for_coordinator(svc):
    for name in ("arbiter", "gateway"):
        assert _handle(svc, _signed("crl", {}, _claim(svc, name)))["status"] == 403
    assert _handle(svc, {"op": "crl", "params": {}})["status"] == 403


def test_replay_and_clock_window(svc):
    coordinator = _claim(svc, "coordinator")
    guard = ReplayGuard(max_skew=60)
    req = _signed("crl", {}, coordinator)
    assert _handle(svc, req, guard)["status"] == 200
    replay = _handle(svc, req, guard)
    assert replay["status"] == 403 and "repetido" in replay["error"]
    now = time.time()
    for skew in (-61, 61):
        late = _signed("crl", {}, coordinator, now=now + skew)
        assert _handle(svc, late, guard, now=now)["status"] == 403
    ok = _signed("crl", {}, coordinator, now=now - 59)
    assert _handle(svc, ok, guard, now=now)["status"] == 200


def test_replay_guard_forgets_old_nonces():
    guard = ReplayGuard(max_skew=10)
    guard.check(100, "a" * 32, now=100)
    guard.check(105, "b" * 32, now=111)  # "a" expira aqui
    assert "a" * 32 not in guard._seen
    with pytest.raises(AuthError):
        guard.check(105, "b" * 32, now=112)


def test_bad_signature_does_not_consume_nonce(svc):
    coordinator = _claim(svc, "coordinator")
    guard = ReplayGuard()
    req = _signed("crl", {}, coordinator)
    good_sig = req["auth"]["signature"]
    req["auth"]["signature"] = base64.b64encode(b"\x00" * 64).decode()
    assert _handle(svc, req, guard)["status"] == 403
    req["auth"]["signature"] = good_sig
    assert _handle(svc, req, guard)["status"] == 200


@pytest.mark.parametrize("request_", [
    {"op": "nada"},
    {"op": "health", "params": {"x": "1"}},
    {"op": "member_certificate", "params": {"member_id": "m1"}},
    {"op": "revoke", "params": {"serial": "1", "extra": "2"}},
])
def test_routing_and_params(svc, request_):
    out = _handle(svc, request_)
    assert out["status"] in (400, 404) and "error" in out


def test_internal_error_hides_details(svc, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("segredo interno")
    monkeypatch.setattr(svc, "request_service_certificate", boom)
    out = _handle(svc, protocol.build_request("service_certificate", {"name": "gateway", "csr": _pem_csr()}))
    assert out == {"status": 500, "error": "Erro interno."}


# --- Servidor no socket ---

def test_socket_permissions_and_health(server):
    assert stat.S_ISSOCK(server.path.lstat().st_mode)
    assert stat.S_IMODE(server.path.stat().st_mode) == 0o660
    assert protocol.call(server.path, {"op": "health"}) == {"status": 200, "state": "ok"}


def test_full_flow_over_socket(server, ca):
    key = ec.generate_private_key(ec.SECP256R1())
    out = protocol.call(server.path, protocol.build_request(
        "service_certificate", {"name": "coordinator", "csr": _pem_csr(key)}))
    assert out["status"] == 200
    ident = (key, _cert(out["certificate"]))
    member = protocol.call(server.path, _signed(
        "member_certificate", {"member_id": "op-1", "csr": _member_csr()}, ident))
    assert member["status"] == 200
    revoked = protocol.call(server.path, _signed("revoke", {"serial": member["serial"]}, ident))
    crl = x509.load_pem_x509_crl(revoked["crl"].encode())
    assert ca_mod.crl_contains(crl, int(member["serial"], 16))


def test_bad_frame_gets_400(server):
    out = _raw(server.path, struct.pack(">I", 3) + b"{x}")
    assert out["status"] == 400


def test_server_close_removes_socket(svc, short_dir):
    srv = CAUnixServer(short_dir / "ca.sock", svc)
    assert srv.path.exists()
    srv.server_close()
    assert not srv.path.exists()


def test_stale_socket_is_replaced(svc, short_dir):
    path = short_dir / "ca.sock"
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(path))
    stale.close()  # ficheiro fica, ninguém escuta
    srv = CAUnixServer(path, svc)
    srv.server_close()


def test_refuses_when_another_ca_listens(server, svc):
    with pytest.raises(CAError):
        CAUnixServer(server.path, svc)


def test_refuses_regular_file_and_long_path(svc, short_dir):
    path = short_dir / "ca.sock"
    path.write_text("não sou um socket")
    with pytest.raises(CAError):
        CAUnixServer(path, svc)
    with pytest.raises(CAError):
        CAUnixServer(short_dir / ("x" * 120), svc)


def test_idle_connection_does_not_block(server):
    idle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    idle.connect(str(server.path))
    try:
        assert protocol.call(server.path, {"op": "health"}, timeout=2)["status"] == 200
    finally:
        idle.close()


def test_deadline_cuts_slow_client(server):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(str(server.path))
        s.settimeout(10)
        start = time.monotonic()
        body = b'{"op":"health"}'
        s.sendall(struct.pack(">I", len(body) + 100))  # promete mais do que envia
        for ch in body:
            try:
                s.sendall(bytes([ch]))
            except OSError:
                break
            time.sleep(0.25)
        try:
            data = s.recv(100)
        except OSError:
            data = b""
        assert data == b"" and time.monotonic() - start < 6


def test_connection_limit(svc, short_dir):
    srv = CAUnixServer(short_dir / "ca.sock", svc, max_connections=2, io_timeout=3, deadline=3)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    held = []
    try:
        for _ in range(2):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(str(srv.path))
            held.append(s)
        time.sleep(0.2)
        assert _raw(srv.path, protocol.encode_message({"op": "health"}), timeout=2) is None
        for s in held:
            s.close()
        held.clear()
        time.sleep(0.2)
        assert protocol.call(srv.path, {"op": "health"})["status"] == 200
    finally:
        for s in held:
            s.close()
        srv.shutdown()
        srv.server_close()
        thread.join(5)


def test_concurrent_tofu_single_winner(server):
    results = []

    def claim():
        req = protocol.build_request("service_certificate", {"name": "gateway", "csr": _pem_csr()})
        results.append(protocol.call(server.path, req)["status"])

    threads = [threading.Thread(target=claim) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert sorted(results) == [200] + [409] * 7


def test_no_output(server, capfd):
    protocol.call(server.path, {"op": "health"})
    _raw(server.path, b"\x00\x00\x00\x03{x}")
    _raw(server.path, b"lixo")
    time.sleep(0.1)
    out, err = capfd.readouterr()
    assert out == "" and err == ""


# --- Arranque pelas variáveis de ambiente ---

def test_load_from_env_requires_dir_and_passphrase(tmp_path):
    for env in ({}, {"FED_CA_DIR": str(tmp_path)}, {"FED_CA_PASSPHRASE": PW}):
        with pytest.raises(CAError):
            service.load_from_env(env)


def test_load_from_env_without_table_creates_nothing(tmp_path):
    with pytest.raises(CAError):
        service.load_from_env({"FED_CA_DIR": str(tmp_path / "ca"), "FED_CA_PASSPHRASE": PW})
    assert not (tmp_path / "ca").exists()


def test_load_from_env_long_socket_path_creates_nothing(tmp_path):
    table = tmp_path / "s.json"
    table.write_text(json.dumps(TABLE))
    with pytest.raises(CAError):
        service.load_from_env({"FED_CA_DIR": str(tmp_path / "ca"), "FED_CA_PASSPHRASE": PW,
                               "FED_CA_SERVICES": str(table),
                               "FED_CA_SOCKET": str(tmp_path / ("x" * 120))})
    assert not (tmp_path / "ca").exists()


def test_load_from_env_starts(short_dir):
    table = short_dir / "s.json"
    table.write_text(json.dumps(TABLE))
    srv = service.load_from_env({"FED_CA_DIR": str(short_dir / "ca"), "FED_CA_PASSPHRASE": PW,
                                 "FED_CA_SERVICES": str(table)})
    try:
        assert srv.path == short_dir / "ca" / service.SOCKET_FILE and srv.path.exists()
    finally:
        srv.server_close()

"""Testes das chaves do Coordinator (src/coordinator/keys.py).

Os testes de `init_keys` e `_write_new_private` verificam o que já está feito. Os de
`load_keys`, `current_vault_generation` e `export_public_keys` descrevem o comportamento
combinado e falham até essas funções existirem.
"""

import json
import shutil
import stat
import tempfile
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from src.ca import client as ca_client
from src.ca import policy
from src.ca.ca import CertificateAuthority
from src.ca.policy import CAPolicy
from src.ca.service import CAUnixServer
from src.common import channel as ch
from src.common import crypto
from src.coordinator import keys
from src.coordinator.keys import (ARBITER_VAULT_KEY_FILE, GATEWAY_TRANSPORT_KEY_FILE,
                                  SIGNING_KEY_FILE, TRANSPORT_KEY_FILE, CoordinatorKeyError,
                                  init_keys)

PW = "pw"
OWN_FILES = (SIGNING_KEY_FILE, TRANSPORT_KEY_FILE, "vault-1.key.pem")
TABLE = {name: {"dns": [f"{name}.lan"]} for name in ("coordinator", "arbiter", "gateway", "tsa")}


# --- Auxiliares ---

def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _snapshot(folder: Path) -> dict[str, bytes]:
    return {f.name: f.read_bytes() for f in folder.iterdir() if f.is_file()}


def _spki(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)


def _pem_private(key, passphrase=PW) -> bytes:
    """Serializa sem as verificações do crypto.py (para criar chaves inválidas de propósito)."""
    enc = (serialization.BestAvailableEncryption(passphrase.encode()) if passphrase
           else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def _pem_public(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


@pytest.fixture(scope="module")
def oob_keys():
    """Chaves privadas do Arbiter (cofre) e do Gateway (transporte); só as públicas vão para a pasta."""
    return crypto.generate_rsa_keypair()[0], crypto.generate_rsa_keypair()[0]


@pytest.fixture
def short_dir():
    """Caminho curto: o caminho de um socket Unix tem de caber em ~100 bytes."""
    d = Path(tempfile.mkdtemp(prefix="fck-", dir="/tmp"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def ca(tmp_path):
    return CertificateAuthority.bootstrap(tmp_path / "ca", PW)


@pytest.fixture
def sock(ca, tmp_path, short_dir):
    path = tmp_path / "services.json"
    path.write_text(json.dumps(TABLE))
    server = CAUnixServer(short_dir / "ca.sock", CAPolicy(ca, policy.load_services(path)))
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    yield server.path
    server.shutdown()
    server.server_close()
    thread.join(5)


@pytest.fixture
def folder(tmp_path, ca, oob_keys):
    """Pasta do Coordinator pronta: raiz e chaves públicas de fora de banda + chaves próprias."""
    folder = tmp_path / "pki" / "coordinator"
    folder.mkdir(parents=True)
    (folder / ca_client.ROOT_FILE).write_bytes(
        ca.root_cert.public_bytes(serialization.Encoding.PEM))
    arbiter, gateway = oob_keys
    (folder / ARBITER_VAULT_KEY_FILE).write_bytes(_pem_public(arbiter))
    (folder / GATEWAY_TRANSPORT_KEY_FILE).write_bytes(_pem_public(gateway))
    assert init_keys(folder, PW) is True
    return folder


@pytest.fixture
def loaded(folder, sock):
    return keys.load_keys(folder, PW, sock)


# ============================================================
# init_keys
# ============================================================

def test_init_creates_three_encrypted_keys(tmp_path):
    folder = tmp_path / "coord"
    assert init_keys(folder, PW) is True
    assert _mode(folder) == 0o700
    for name in OWN_FILES:
        path = folder / name
        assert _mode(path) == 0o600
        assert path.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")


def test_init_key_types(tmp_path):
    init_keys(tmp_path, PW)
    assert isinstance(crypto.ed25519_private_from_pem((tmp_path / SIGNING_KEY_FILE).read_bytes(), PW),
                      ed25519.Ed25519PrivateKey)
    for name in (TRANSPORT_KEY_FILE, "vault-1.key.pem"):
        key = crypto.rsa_private_from_pem((tmp_path / name).read_bytes(), PW)
        assert key.key_size == 3072


def test_init_keys_are_distinct(tmp_path):
    init_keys(tmp_path, PW)
    transport = crypto.rsa_private_from_pem((tmp_path / TRANSPORT_KEY_FILE).read_bytes(), PW)
    vault = crypto.rsa_private_from_pem((tmp_path / "vault-1.key.pem").read_bytes(), PW)
    assert _spki(transport.public_key()) != _spki(vault.public_key())


def test_init_is_idempotent(tmp_path):
    init_keys(tmp_path, PW)
    before = _snapshot(tmp_path)
    assert init_keys(tmp_path, PW) is False
    assert _snapshot(tmp_path) == before


def test_init_ignores_other_files_in_folder(tmp_path, oob_keys):
    """A pasta nunca está vazia (raiz, chaves de fora de banda): isso não pode impedir a criação."""
    (tmp_path / ca_client.ROOT_FILE).write_text("raiz")
    (tmp_path / ARBITER_VAULT_KEY_FILE).write_bytes(_pem_public(oob_keys[0]))
    assert init_keys(tmp_path, PW) is True
    assert all((tmp_path / name).exists() for name in OWN_FILES)


@pytest.mark.parametrize("missing", OWN_FILES)
def test_init_partial_state_rejected_without_changes(tmp_path, missing):
    init_keys(tmp_path, PW)
    (tmp_path / missing).unlink()
    before = _snapshot(tmp_path)
    with pytest.raises(CoordinatorKeyError, match="parcial"):
        init_keys(tmp_path, PW)
    assert _snapshot(tmp_path) == before


@pytest.mark.parametrize("present", OWN_FILES)
def test_init_single_leftover_file_rejected(tmp_path, present):
    (tmp_path / present).write_bytes(b"resto de um arranque anterior")
    with pytest.raises(CoordinatorKeyError, match="parcial"):
        init_keys(tmp_path, PW)
    assert [f.name for f in tmp_path.iterdir()] == [present]


@pytest.mark.parametrize("passphrase", [None, ""])
def test_init_requires_passphrase(tmp_path, passphrase):
    with pytest.raises(CoordinatorKeyError, match="passphrase"):
        init_keys(tmp_path / "coord", passphrase)
    assert not (tmp_path / "coord").exists()


@pytest.mark.parametrize("name", ["vault-01.key.pem", "vault-x.key.pem", "vault-0.key.pem",
                                  "vault-1.pem", "vault-1.key.pem.bak"])
def test_init_rejects_bad_vault_names(tmp_path, name):
    (tmp_path / name).write_bytes(b"x")
    with pytest.raises(CoordinatorKeyError, match="cofre"):
        init_keys(tmp_path, PW)


def test_vault_generations_sorted(tmp_path):
    for n in (10, 2, 1):
        (tmp_path / f"vault-{n}.key.pem").write_bytes(b"x")
    assert keys._vault_generation(tmp_path) == [1, 2, 10]


def test_write_new_private_never_overwrites(tmp_path):
    path = tmp_path / "k.pem"
    keys._write_new_private(path, b"original")
    assert _mode(path) == 0o600
    with pytest.raises(CoordinatorKeyError):
        keys._write_new_private(path, b"outro")
    assert path.read_bytes() == b"original"


# ============================================================
# load_keys
# ============================================================

def test_load_obtains_certificate_then_works_without_ca(folder, sock):
    first = keys.load_keys(folder, PW, sock)
    assert first.identity.name == "coordinator"
    assert (folder / ca_client.CERT_FILE).exists()
    second = keys.load_keys(folder, PW)  # sem socket: usa o cert.pem já guardado
    assert second.identity.cert == first.identity.cert
    assert _spki(second.signing_key.public_key()) == _spki(first.signing_key.public_key())


def test_load_returns_expected_types(loaded, oob_keys):
    assert isinstance(loaded.signing_key, ed25519.Ed25519PrivateKey)
    assert isinstance(loaded.transport_key, rsa.RSAPrivateKey)
    assert set(loaded.vault_keys) == {1}
    assert isinstance(loaded.vault_keys[1], rsa.RSAPrivateKey)
    assert loaded.current_vault_generation == 1
    assert _spki(loaded.arbiter_vault_public) == _spki(oob_keys[0].public_key())
    assert _spki(loaded.gateway_transport_public) == _spki(oob_keys[1].public_key())


def test_load_without_certificate_and_without_ca(folder):
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, PW)


def test_load_with_unreachable_ca(folder, short_dir):
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, PW, short_dir / "nao-existe.sock")


def test_load_does_not_create_own_keys(tmp_path, sock):
    """Criar chaves é só com init_keys; load_keys nunca gera nada."""
    folder = tmp_path / "vazia"
    folder.mkdir()
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, PW, sock)
    assert not any((folder / name).exists() for name in OWN_FILES)


@pytest.mark.parametrize("missing", OWN_FILES)
def test_load_rejects_missing_own_key(folder, sock, missing):
    (folder / missing).unlink()
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, PW, sock)


def test_load_wrong_passphrase(folder, sock):
    keys.load_keys(folder, PW, sock)
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, "errada")


@pytest.mark.parametrize("passphrase", [None, ""])
def test_load_requires_passphrase(folder, passphrase):
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, passphrase)


@pytest.mark.parametrize("name", OWN_FILES)
def test_load_rejects_unencrypted_private_key(folder, sock, name):
    """Uma chave em claro no disco é recusada (o load_pem_private_key lança TypeError)."""
    pem = (folder / name).read_bytes()
    key = serialization.load_pem_private_key(pem, PW.encode())
    (folder / name).write_bytes(_pem_private(key, passphrase=None))
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, PW, sock)


@pytest.mark.parametrize("name, key_factory", [
    (SIGNING_KEY_FILE, lambda: rsa.generate_private_key(65537, 3072)),
    (TRANSPORT_KEY_FILE, lambda: ed25519.Ed25519PrivateKey.generate()),
    (TRANSPORT_KEY_FILE, lambda: rsa.generate_private_key(65537, 2048)),
    ("vault-1.key.pem", lambda: ed25519.Ed25519PrivateKey.generate()),
    ("vault-1.key.pem", lambda: rsa.generate_private_key(65537, 2048)),
])
def test_load_rejects_wrong_key_type(folder, sock, name, key_factory):
    (folder / name).write_bytes(_pem_private(key_factory()))
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, PW, sock)


def test_load_rejects_corrupted_key(folder, sock):
    (folder / SIGNING_KEY_FILE).write_bytes(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nlixo\n")
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, PW, sock)


@pytest.mark.parametrize("name", [ARBITER_VAULT_KEY_FILE, GATEWAY_TRANSPORT_KEY_FILE])
def test_load_missing_out_of_band_key_names_the_file(folder, sock, name):
    (folder / name).unlink()
    with pytest.raises(CoordinatorKeyError, match=name.replace(".", r"\.")):
        keys.load_keys(folder, PW, sock)


@pytest.mark.parametrize("name", [ARBITER_VAULT_KEY_FILE, GATEWAY_TRANSPORT_KEY_FILE])
@pytest.mark.parametrize("bad", [
    lambda: _pem_public(rsa.generate_private_key(65537, 2048)),
    lambda: _pem_public(ed25519.Ed25519PrivateKey.generate()),
    lambda: b"isto nao e uma chave",
])
def test_load_rejects_bad_out_of_band_key(folder, sock, name, bad):
    (folder / name).write_bytes(bad())
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, PW, sock)


def test_load_several_vault_generations(folder, sock):
    second = crypto.generate_rsa_keypair()[0]
    (folder / "vault-2.key.pem").write_bytes(crypto.rsa_private_to_pem(second, PW))
    loaded = keys.load_keys(folder, PW, sock)
    assert set(loaded.vault_keys) == {1, 2}
    assert loaded.current_vault_generation == 2
    assert _spki(loaded.vault_keys[2].public_key()) == _spki(second.public_key())


def test_load_after_old_vault_generation_destroyed(folder, sock):
    """Depois da rotação, vault-1 pode ser destruída; basta haver uma geração."""
    second = crypto.generate_rsa_keypair()[0]
    (folder / "vault-2.key.pem").write_bytes(crypto.rsa_private_to_pem(second, PW))
    (folder / "vault-1.key.pem").unlink()
    loaded = keys.load_keys(folder, PW, sock)
    assert set(loaded.vault_keys) == {2}
    assert loaded.current_vault_generation == 2


def test_load_rejects_bad_vault_name(folder, sock):
    (folder / "vault-01.key.pem").write_bytes(b"x")
    with pytest.raises(CoordinatorKeyError):
        keys.load_keys(folder, PW, sock)


# ============================================================
# Separação de chaves e export_public_keys
# ============================================================

def test_all_keys_are_distinct(loaded):
    publics = [loaded.signing_key.public_key(), loaded.transport_key.public_key(),
               loaded.vault_keys[1].public_key(), loaded.identity.key.public_key()]
    assert len({_spki(k) for k in publics}) == 4


def test_export_public_keys_contents(loaded):
    exported = keys.export_public_keys(loaded)
    assert set(exported) == {"signing", "transport", "service"}
    for pem in exported.values():
        assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
        assert b"PRIVATE" not in pem
    assert _spki(serialization.load_pem_public_key(exported["service"])) == \
        _spki(loaded.identity.cert.public_key())


def test_exported_signing_key_verifies_credentials(loaded):
    pk = crypto.ed25519_public_from_pem(keys.export_public_keys(loaded)["signing"])
    signature = crypto.sign_directory(loaded.signing_key, 1, [b"membro"])
    assert crypto.verify_directory(pk, 1, [b"membro"], signature)


def test_exported_transport_key_opens_channel_parts(loaded):
    pk = crypto.rsa_public_from_pem(keys.export_public_keys(loaded)["transport"])
    ctx = ch.RequestContext.new("coordinator", "POST", "/enroll")
    sealed = ch.seal_part(pk, ch.LABEL_ENROLL, b"CODIGO", ctx)
    assert ch.open_part(loaded.transport_key, ch.LABEL_ENROLL, sealed, ctx) == b"CODIGO"


def test_exported_service_key_pins_channel_responses(loaded):
    """Liga o passo 2a ao canal: o membro fixa a chave "service" do kit nas respostas."""
    pk = serialization.load_pem_public_key(keys.export_public_keys(loaded)["service"])
    ctx = ch.RequestContext.new("coordinator", "POST", "/enroll")
    response = ch.build_signed_response(ctx, 200, {"member_id": "m-1"},
                                        private_key=loaded.identity.key,
                                        certificate=loaded.identity.cert)
    verified = ch.verify_signed_response(response, ctx,
                                         check_certificate=ch.pin_public_key(pk, "coordinator"))
    assert verified.params == {"member_id": "m-1"}

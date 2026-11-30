"""Testes da CA privada (passo 2 do plano). Correr a partir da raiz do projeto: python -m pytest."""

from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from src.ca import ca as ca_mod
from src.ca.ca import CAError, CertificateAuthority, CRLError, CSRError

PW = "passphrase-de-teste"


@pytest.fixture
def ca(tmp_path):
    return CertificateAuthority.bootstrap(tmp_path / "ca", PW)


def _boot(d, pw=PW, **kw):
    return CertificateAuthority.bootstrap(d, pw, **kw)


def _snapshot(d):
    return {f.name: f.read_bytes() for f in sorted(d.iterdir())}


def _tls(d):
    return x509.load_pem_x509_certificate((d / ca_mod.TLS_CERT_FILE).read_bytes())


def _spki(pub):
    return pub.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def _cn(cert):
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def _ext(cert, cls):
    return cert.extensions.get_extension_for_class(cls)


def _member_csr(cn: str = "x"):
    """CSR de login de membro (Ed25519, como exige a CA)."""
    return ca_mod.generate_csr(cn, ed25519.Ed25519PrivateKey.generate())[1]


# --- Arranque (bootstrap) e hierarquia ---

def test_bootstrap_creates_hierarchy(ca, tmp_path):
    root, issuing = ca.root_cert, ca.cert
    # raiz: autoassinada, pathLen=1, só keyCertSign/cRLSign
    assert root.subject == root.issuer
    root.verify_directly_issued_by(root)
    bc = _ext(root, x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 1
    ku = _ext(root, x509.KeyUsage)
    assert ku.critical and ku.value.key_cert_sign and ku.value.crl_sign and not ku.value.digital_signature
    # intermédia: assinada pela raiz, pathLen=0, mesma KeyUsage, dentro da validade da raiz
    issuing.verify_directly_issued_by(root)
    assert issuing.issuer == root.subject and issuing.subject != root.subject
    bc = _ext(issuing, x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 0
    ku = _ext(issuing, x509.KeyUsage)
    assert ku.critical and ku.value.key_cert_sign and ku.value.crl_sign and not ku.value.digital_signature
    assert issuing.not_valid_after_utc <= root.not_valid_after_utc
    assert ca.chain == [issuing, root]
    assert ca.fingerprint == ca_mod.fingerprint(root) and len(ca.fingerprint) == 64
    # TLS da CA: emitido pela intermédia, serverAuth, SAN por omissão
    tls = _tls(tmp_path / "ca")
    tls.verify_directly_issued_by(issuing)
    assert not _ext(tls, x509.BasicConstraints).value.ca
    assert list(_ext(tls, x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.SERVER_AUTH]
    san = _ext(tls, x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["localhost"]
    assert [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]
    assert ca._state["issued"][ca_mod.serial_to_hex(tls.serial_number)]["kind"] == ca_mod.TLS_KIND


def test_tls_san_from_arguments(tmp_path):
    _boot(tmp_path / "ca", tls_dns=["ca.federacao.lan"], tls_ips=["10.0.0.5"])
    san = _ext(_tls(tmp_path / "ca"), x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["ca.federacao.lan"]
    assert [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["10.0.0.5"]
    for kw in ({"tls_dns": [], "tls_ips": []}, {"tls_ips": ["não-é-ip"]}):
        with pytest.raises(CAError):
            _boot(tmp_path / "outra", **kw)
        assert not (tmp_path / "outra").exists()  # validado antes de criar a pasta


def test_keys_encrypted_and_private(ca, tmp_path):
    d = tmp_path / "ca"
    assert d.stat().st_mode & 0o777 == 0o700
    for name in (ca_mod.ROOT_KEY_FILE, ca_mod.ISSUING_KEY_FILE, ca_mod.TLS_KEY_FILE):
        path = d / name
        assert path.stat().st_mode & 0o777 == 0o600
        pem = path.read_bytes()
        assert b"ENCRYPTED" in pem
        with pytest.raises(TypeError):
            serialization.load_pem_private_key(pem, password=None)


def test_object_holds_only_issuing_key(ca, tmp_path):
    root_pub = _spki(ca.root_cert.public_key())
    assert _spki(ca.key.public_key()) == _spki(ca.cert.public_key())
    held = [v for v in vars(ca).values() if isinstance(v, ec.EllipticCurvePrivateKey)]
    assert held == [ca.key]
    assert all(_spki(k.public_key()) != root_pub for k in held)


def test_bootstrap_is_idempotent(ca, tmp_path):
    d = tmp_path / "ca"
    before = _snapshot(d)
    again = _boot(d)
    assert _snapshot(d) == before  # nada reescrito
    assert again.fingerprint == ca.fingerprint and again.cert == ca.cert


def test_bootstrap_without_root_key(ca, tmp_path):
    """Raiz retirada do dispositivo (offline): a CA arranca e emite na mesma."""
    d = tmp_path / "ca"
    (d / ca_mod.ROOT_KEY_FILE).rename(tmp_path / "pen-usb.pem")
    again = _boot(d)
    assert again.cert == ca.cert
    again.issue_member_cert(_member_csr(), "m1")


def test_issuing_recreated_only_without_issued_certs(tmp_path):
    d = tmp_path / "ca"
    ca = _boot(d)
    old = ca.cert
    for f in (ca_mod.ISSUING_KEY_FILE, ca_mod.ISSUING_CERT_FILE):
        (d / f).unlink()
    ca2 = _boot(d)  # só havia o TLS da própria CA: pode recriar
    assert ca2.cert != old and ca2.root_cert == ca.root_cert
    ca2.cert.verify_directly_issued_by(ca2.root_cert)
    _tls(d).verify_directly_issued_by(ca2.cert)  # o TLS antigo foi reemitido

    ca2.issue_member_cert(_member_csr(), "m1")
    for f in (ca_mod.ISSUING_KEY_FILE, ca_mod.ISSUING_CERT_FILE):
        (d / f).unlink()
    before = _snapshot(d)
    with pytest.raises(CAError, match="emitidos"):
        _boot(d)
    assert _snapshot(d) == before


def test_missing_issuing_needs_root_key(ca, tmp_path):
    d = tmp_path / "ca"
    for f in (ca_mod.ROOT_KEY_FILE, ca_mod.ISSUING_KEY_FILE, ca_mod.ISSUING_CERT_FILE):
        (d / f).unlink()
    with pytest.raises(CAError, match="root.key.pem"):
        _boot(d)


@pytest.mark.parametrize("missing", [
    ca_mod.ROOT_CERT_FILE, ca_mod.ISSUING_KEY_FILE, ca_mod.ISSUING_CERT_FILE,
    ca_mod.TLS_KEY_FILE, ca_mod.TLS_CERT_FILE, ca_mod.STATE_FILE])
def test_partial_state_rejected_without_changes(ca, tmp_path, missing):
    d = tmp_path / "ca"
    (d / missing).unlink()
    before = _snapshot(d)
    with pytest.raises(CAError):
        _boot(d)
    assert _snapshot(d) == before


def test_tls_pair_missing_is_reissued(ca, tmp_path):
    d = tmp_path / "ca"
    old = _tls(d)
    for f in (ca_mod.TLS_KEY_FILE, ca_mod.TLS_CERT_FILE):
        (d / f).unlink()
    _boot(d)
    assert _tls(d).serial_number != old.serial_number


def test_issuing_from_other_root_rejected(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    _boot(a)
    _boot(b)
    # intermédia (par completo) de outra raiz
    for f in (ca_mod.ISSUING_KEY_FILE, ca_mod.ISSUING_CERT_FILE):
        (a / f).write_bytes((b / f).read_bytes())
    with pytest.raises(CAError, match="não foi emitido por esta raiz"):
        _boot(a)
    # certificado certo, chave de outra intermédia
    c = tmp_path / "c"
    _boot(c)
    (c / ca_mod.ISSUING_KEY_FILE).write_bytes((b / ca_mod.ISSUING_KEY_FILE).read_bytes())
    with pytest.raises(CAError, match="não corresponde"):
        _boot(c)


def test_expired_tls_is_reissued(ca, tmp_path):
    d = tmp_path / "ca"
    old = _tls(d)
    later = old.not_valid_after_utc + timedelta(days=1)
    again = _boot(d, now=later)
    new = _tls(d)
    assert new.serial_number != old.serial_number
    assert new.not_valid_after_utc > later
    new.verify_directly_issued_by(again.cert)


def test_expired_issuing_rejected(ca, tmp_path):
    with pytest.raises(CAError, match="intermédia expirou"):
        _boot(tmp_path / "ca", now=ca.cert.not_valid_after_utc + timedelta(days=1))


def test_passphrase_required_and_checked(ca, tmp_path):
    with pytest.raises(CAError):
        _boot(tmp_path / "outra", "")
    with pytest.raises(CAError):
        _boot(tmp_path / "ca", "errada")


# --- Certificados de servidor ---

def test_server_cert(ca):
    _, csr = ca_mod.generate_csr("evil-cn-from-csr")
    cert = ca.issue_server_cert(csr, "kafka", dns_names=["kafka", "localhost"], ip_addresses=["127.0.0.1"])
    assert _cn(cert) == "kafka"  # o subject vem da CA, não do CSR
    for host in ("kafka", "localhost", "127.0.0.1"):
        ca_mod.verify_server_certificate(cert, ca.root_cert, [ca.cert], host)
    assert not _ext(cert, x509.BasicConstraints).value.ca
    assert _ext(cert, x509.ExtendedKeyUsage).value == x509.ExtendedKeyUsage(
        [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH])
    # Serve de cliente TLS (serviço) mas nunca de membro.
    assert ca_mod.verify_service_certificate(cert, ca.root_cert, [ca.cert], {"kafka"}) == "kafka"
    with pytest.raises(CAError):
        ca_mod.verify_service_certificate(cert, ca.root_cert, [ca.cert], {"coordinator"})
    with pytest.raises(CAError):
        ca_mod.verify_member_certificate(cert, ca.root_cert, [ca.cert])
    san = _ext(cert, x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["kafka", "localhost"]
    assert [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]
    assert cert.not_valid_after_utc <= ca.cert.not_valid_after_utc


def test_server_cert_requires_san_and_valid_ip(ca):
    _, csr = ca_mod.generate_csr("x")
    with pytest.raises(CAError):
        ca.issue_server_cert(csr, "x")
    with pytest.raises(CAError):
        ca.issue_server_cert(csr, "x", ip_addresses=["não-é-ip"])


def test_leaf_validity_capped_by_issuing(tmp_path):
    ca = _boot(tmp_path / "ca", issuing_days=30)
    _, csr = ca_mod.generate_csr("x")
    cert = ca.issue_server_cert(csr, "x", dns_names=["x"], days=365)
    assert cert.not_valid_after_utc == ca.cert.not_valid_after_utc


def test_cannot_issue_after_issuing_expiry(tmp_path):
    ca = _boot(tmp_path / "ca", issuing_days=1)
    _, csr = ca_mod.generate_csr("x")
    late = ca.cert.not_valid_after_utc + timedelta(days=1)
    with pytest.raises(CAError):
        ca.issue_server_cert(csr, "x", dns_names=["x"], now=late)


# --- TSA ---

def test_tsa_cert_has_critical_timestamping_eku_only(ca):
    _, csr = ca_mod.generate_csr("tsa")
    cert = ca.issue_tsa_cert(csr, "tsa")
    eku = _ext(cert, x509.ExtendedKeyUsage)
    assert eku.critical
    assert list(eku.value) == [ExtendedKeyUsageOID.TIME_STAMPING]
    cert.verify_directly_issued_by(ca.cert)
    # Só serve para carimbos: nem TLS de servidor nem login de cliente.
    with pytest.raises(CAError):
        ca_mod.verify_server_certificate(cert, ca.root_cert, [ca.cert], "tsa")
    with pytest.raises(CAError):
        ca_mod.verify_member_certificate(cert, ca.root_cert, [ca.cert])


# --- Membros ---

def test_member_cert(ca):
    sk = ed25519.Ed25519PrivateKey.generate()
    _, csr = ca_mod.generate_csr("o-que-o-membro-escreveu", sk)
    cert = ca.issue_member_cert(csr, "membro-001")
    assert _cn(cert) == "membro-001"
    assert list(_ext(cert, x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    san = _ext(cert, x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == ["urn:fed:member:membro-001"]
    assert cert.public_key().public_bytes_raw() == sk.public_key().public_bytes_raw()
    assert ca_mod.verify_member_certificate(cert, ca.root_cert, [ca.cert]) == "membro-001"


def test_member_serials_unique_and_recorded(ca):
    serials = set()
    for i in range(5):
        _, csr = ca_mod.generate_csr("m", ed25519.Ed25519PrivateKey.generate())
        serials.add(ca.issue_member_cert(csr, f"m{i}").serial_number)
    assert len(serials) == 5
    assert all(ca_mod.serial_to_hex(s) in ca._state["issued"] for s in serials)


@pytest.mark.parametrize("bad", ["", " x", "x ", "a" * 65, "a\nb", "a b", "a/b", "a:b", "ç", None])
def test_member_id_validation(ca, bad):
    _, csr = ca_mod.generate_csr("m", ed25519.Ed25519PrivateKey.generate())
    with pytest.raises(CAError):
        ca.issue_member_cert(csr, bad)


# --- Validação de CSR ---

def test_csr_with_bad_signature_rejected(ca):
    _, csr = ca_mod.generate_csr("x", ed25519.Ed25519PrivateKey.generate())
    der = bytearray(csr.public_bytes(serialization.Encoding.DER))
    der[-1] ^= 0xFF
    bad = x509.load_der_x509_csr(bytes(der))
    with pytest.raises(CSRError):
        ca.issue_member_cert(bad, "m1")


@pytest.fixture(scope="module")
def rsa3072():
    return rsa.generate_private_key(65537, 3072)


def test_member_csr_requires_ed25519(ca, rsa3072):
    """Membros: só Ed25519 (sk_login). Chaves fortes de outro tipo também são recusadas."""
    for key in (rsa3072, ec.generate_private_key(ec.SECP256R1()),
                ec.generate_private_key(ec.SECP384R1())):
        _, csr = ca_mod.generate_csr("x", key)
        with pytest.raises(CSRError):
            ca.issue_member_cert(csr, "m1")
    assert all(i["kind"] != "member" for i in ca._state["issued"].values())  # nada foi emitido
    _, csr = ca_mod.generate_csr("x", ed25519.Ed25519PrivateKey.generate())
    ca.issue_member_cert(csr, "ok")


def test_server_csr_key_policy(ca, rsa3072):
    """Servidores e TSA: RSA >= 3072, ECDSA P-256/P-384 ou Ed25519."""
    for key in (rsa.generate_private_key(65537, 2048), ec.generate_private_key(ec.SECP256K1())):
        _, csr = ca_mod.generate_csr("x", key)
        with pytest.raises(CSRError):
            ca.issue_server_cert(csr, "srv", dns_names=["srv"])
        with pytest.raises(CSRError):
            ca.issue_tsa_cert(csr, "tsa")
    for key in (rsa3072, ec.generate_private_key(ec.SECP384R1()), ed25519.Ed25519PrivateKey.generate()):
        _, csr = ca_mod.generate_csr("x", key)
        ca.issue_server_cert(csr, "srv", dns_names=["srv"])


# --- Verificação de cadeia ---

def _server_cert(ca, host="gateway"):
    _, csr = ca_mod.generate_csr(host)
    return ca.issue_server_cert(csr, host, dns_names=[host])


def test_member_chain_failures(ca, tmp_path):
    cert = ca.issue_member_cert(_member_csr(), "m1")
    other = _boot(tmp_path / "other")
    cases = [
        (other.root_cert, [other.cert], None),           # outra raiz
        (ca.root_cert, [other.cert], None),              # intermédia de outra raiz
        (ca.root_cert, [], None),                        # sem a intermédia
        (ca.cert, [], None),                             # intermédia usada como âncora
        (ca.root_cert, [ca.cert], cert.not_valid_after_utc + timedelta(seconds=1)),   # expirado
        (ca.root_cert, [ca.cert], cert.not_valid_before_utc - timedelta(minutes=1)),  # ainda não válido
    ]
    for root, inter, now in cases:
        with pytest.raises(CAError):
            ca_mod.verify_member_certificate(cert, root, inter, now=now)


def test_server_chain_failures(ca, tmp_path):
    cert = _server_cert(ca)
    other = _boot(tmp_path / "other")
    ca_mod.verify_server_certificate(cert, ca.root_cert, [ca.cert], "gateway")
    for root, inter, host in ((ca.root_cert, [ca.cert], "outro-host"),
                              (ca.root_cert, [ca.cert], "10.0.0.9"),
                              (other.root_cert, [other.cert], "gateway"),
                              (ca.root_cert, [other.cert], "gateway")):
        with pytest.raises(CAError):
            ca_mod.verify_server_certificate(cert, root, inter, host)


def test_roles_are_not_interchangeable(ca):
    member = ca.issue_member_cert(_member_csr(), "m1")
    server = _server_cert(ca)
    with pytest.raises(CAError):
        ca_mod.verify_member_certificate(server, ca.root_cert, [ca.cert])  # sem clientAuth
    with pytest.raises(CAError):
        ca_mod.verify_server_certificate(member, ca.root_cert, [ca.cert], "m1")  # sem serverAuth


def test_expired_intermediate_invalidates_leaf(tmp_path):
    ca = _boot(tmp_path / "ca", issuing_days=30)
    cert = ca.issue_member_cert(_member_csr(), "m1", days=365)
    # A folha está limitada à validade da intermédia; um dia depois tudo falha.
    later = ca.cert.not_valid_after_utc + timedelta(days=1)
    with pytest.raises(CAError):
        ca_mod.verify_member_certificate(cert, ca.root_cert, [ca.cert], now=later)


def test_member_cert_from_rogue_intermediate_rejected(ca, tmp_path):
    """Uma 'intermédia' com o mesmo nome mas outra chave não liga à raiz."""
    rogue = _boot(tmp_path / "rogue")
    forged = rogue.issue_member_cert(_member_csr(), "m1")
    assert forged.issuer == ca.cert.subject  # mesmo nome por omissão
    with pytest.raises(CAError):
        ca_mod.verify_member_certificate(forged, ca.root_cert, [ca.cert])
    with pytest.raises(CAError):
        ca_mod.verify_member_certificate(forged, ca.root_cert, [rogue.cert])


# --- Revogação e CRL ---

def test_empty_crl_is_valid(ca):
    crl = ca.issue_crl()
    ca_mod.verify_crl(crl, ca.root_cert, ca.cert)
    assert len(list(crl)) == 0
    assert ca_mod.crl_number(crl) == 1


def test_revoke_and_crl(ca):
    csr = _member_csr()
    a = ca.issue_member_cert(csr, "a")
    b = ca.issue_member_cert(csr, "b")
    assert ca.revoke(a.serial_number, "key_compromise") is True
    assert ca.revoke(a.serial_number) is False  # idempotente
    crl = ca_mod.verify_crl(ca.issue_crl(), ca.root_cert, ca.cert)
    assert ca_mod.crl_contains(crl, a.serial_number)
    assert not ca_mod.crl_contains(crl, b.serial_number)
    entry = crl.get_revoked_certificate_by_serial_number(a.serial_number)
    assert entry.extensions.get_extension_for_class(x509.CRLReason).value.reason == x509.ReasonFlags.key_compromise


def test_revoke_unknown_serial_or_reason(ca):
    with pytest.raises(CAError):
        ca.revoke(12345)
    csr = _member_csr()
    cert = ca.issue_member_cert(csr, "a")
    with pytest.raises(CAError):
        ca.revoke(cert.serial_number, "porque-sim")


def test_crl_number_increases_and_stale_rejected(ca):
    first = ca.issue_crl()
    second = ca.issue_crl()
    assert ca_mod.crl_number(second) == ca_mod.crl_number(first) + 1
    ca_mod.verify_crl(second, ca.root_cert, ca.cert, previous_number=ca_mod.crl_number(first))
    with pytest.raises(CRLError):
        ca_mod.verify_crl(first, ca.root_cert, ca.cert, previous_number=ca_mod.crl_number(second))
    with pytest.raises(CRLError):
        ca_mod.verify_crl(second, ca.root_cert, ca.cert, previous_number=ca_mod.crl_number(second))


def test_expired_and_future_crl_rejected(ca):
    crl = ca.issue_crl(days=7)
    with pytest.raises(CRLError):
        ca_mod.verify_crl(crl, ca.root_cert, ca.cert, now=crl.next_update_utc + timedelta(seconds=1))
    with pytest.raises(CRLError):
        ca_mod.verify_crl(crl, ca.root_cert, ca.cert, now=crl.last_update_utc - timedelta(hours=1))


def test_crl_from_other_ca_rejected(ca, tmp_path):
    other = _boot(tmp_path / "other")
    with pytest.raises(CRLError):
        ca_mod.verify_crl(other.issue_crl(), ca.root_cert, ca.cert)


def test_crl_signed_by_impostor_with_same_name_rejected(ca, tmp_path):
    """Mesmo emissor (nome) mas outra chave: a assinatura tem de falhar."""
    impostor = _boot(tmp_path / "imp")
    crl = impostor.issue_crl()
    assert crl.issuer == ca.cert.subject  # mesmo nome por omissão
    with pytest.raises(CRLError):
        ca_mod.verify_crl(crl, ca.root_cert, ca.cert)


def test_crl_with_intermediate_not_from_root_rejected(ca, tmp_path):
    """CRL coerente com a 'intermédia' apresentada, mas essa intermédia não vem da raiz."""
    rogue = _boot(tmp_path / "rogue")
    with pytest.raises(CRLError, match="raiz"):
        ca_mod.verify_crl(rogue.issue_crl(), ca.root_cert, rogue.cert)


def test_crl_rejected_after_intermediate_expiry(tmp_path):
    ca = _boot(tmp_path / "ca", issuing_days=10)
    crl = ca.issue_crl(days=30)  # nextUpdate depois do fim da intermédia
    with pytest.raises(CRLError, match="intermédia"):
        ca_mod.verify_crl(crl, ca.root_cert, ca.cert, now=ca.cert.not_valid_after_utc + timedelta(days=1))


def test_state_persists_across_reload(ca, tmp_path):
    csr = _member_csr()
    cert = ca.issue_member_cert(csr, "a")
    ca.revoke(cert.serial_number)
    ca.issue_crl()
    again = _boot(tmp_path / "ca")
    assert again.is_revoked(cert.serial_number)
    crl = again.issue_crl()
    assert ca_mod.crl_number(crl) == 2
    assert ca_mod.crl_contains(crl, cert.serial_number)


# --- PKCS12 ---

def test_pkcs12_keystore_and_truststore(ca):
    key, csr = ca_mod.generate_csr("kafka")
    cert = ca.issue_server_cert(csr, "kafka", dns_names=["kafka"])
    data = ca_mod.to_pkcs12(key, cert, ca.chain, "pw", "kafka")
    loaded_key, loaded_cert, extra = pkcs12.load_key_and_certificates(data, b"pw")
    assert loaded_cert == cert and extra == [ca.cert, ca.root_cert]
    assert loaded_key.private_numbers() == key.private_numbers()
    trust = pkcs12.load_pkcs12(ca_mod.to_truststore(ca.root_cert, "pw"), b"pw")
    assert [c.certificate for c in trust.additional_certs] == [ca.root_cert]
    with pytest.raises(CAError):
        ca_mod.to_truststore(ca.cert, "pw")  # a intermédia não é âncora
    with pytest.raises(CAError):
        ca_mod.to_pkcs12(key, cert, [], "pw", "kafka")
    with pytest.raises(ValueError):
        pkcs12.load_key_and_certificates(data, b"errada")

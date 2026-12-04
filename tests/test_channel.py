"""Testes do canal comum (src/common/channel.py): pedidos e respostas assinados e partes secretas."""

import base64
import copy

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from src.ca import ca as ca_mod
from src.ca.ca import CertificateAuthority
from src.common import channel as ch
from src.common.channel import ChannelAuthError, ChannelError, NonceGuard, RequestContext
from src.common.crypto import generate_rsa_keypair

NOW = 1_800_000_000
AUD, METHOD, PATH = "coordinator", "POST", "/enroll"


# --- Auxiliares ---

@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    return CertificateAuthority.bootstrap(tmp_path_factory.mktemp("ca"), "pw")


@pytest.fixture(scope="module")
def other_ca(tmp_path_factory):
    return CertificateAuthority.bootstrap(tmp_path_factory.mktemp("outra"), "pw")


def _member(ca, member_id="m-1"):
    key = ed25519.Ed25519PrivateKey.generate()
    return key, ca.issue_member_cert(ca_mod.generate_csr("x", key)[1], member_id)


def _service(ca, name="coordinator", key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    return key, ca.issue_server_cert(ca_mod.generate_csr(name, key)[1], name, dns_names=[f"{name}.lan"])


@pytest.fixture(scope="module")
def member(ca):
    return _member(ca)


@pytest.fixture(scope="module")
def coordinator(ca):
    return _service(ca)


@pytest.fixture(scope="module")
def transport():
    return generate_rsa_keypair()


def _check_member(ca, crl=None):
    """Como no Coordinator: cadeia até à raiz e, se houver CRL, não revogado."""
    def check(cert):
        member_id = ca_mod.verify_member_certificate(cert, ca.root_cert, [ca.cert])
        if crl is not None and ca_mod.crl_contains(crl, cert.serial_number):
            raise ca_mod.CAError("Certificado revogado.")
        return member_id
    return check


def _check_service(ca, allowed=frozenset({"coordinator"})):
    return lambda cert: ca_mod.verify_service_certificate(cert, ca.root_cert, [ca.cert], set(allowed))


def _ctx(audience=AUD, method=METHOD, path=PATH, now=NOW):
    return RequestContext.new(audience, method, path, now=now)


def _request(key, cert, params=None, ctx=None):
    ctx = ctx or _ctx()
    return ctx, ch.build_signed_request(ctx, params if params is not None else {"a": "1"},
                                        private_key=key, certificate=cert)


def _verify(request, check, guard=None, audience=AUD, method=METHOD, path=PATH, now=NOW):
    return ch.verify_signed_request(request, audience=audience, method=method, path=path,
                                    guard=guard or NonceGuard(), check_certificate=check, now=now)


def _response(ctx, key, cert, status=200, params=None, now=NOW):
    return ch.build_signed_response(ctx, status, params if params is not None else {"member_id": "m-1"},
                                    private_key=key, certificate=cert, now=now)


def _flip(b64_text):
    raw = bytearray(base64.b64decode(b64_text))
    raw[-1] ^= 1
    return base64.b64encode(bytes(raw)).decode()


# --- Pedidos: caso válido ---

def test_member_request_round_trip(ca, member):
    key, cert = member
    ctx, request = _request(key, cert, {"csr": "abc", "x": "y"})
    verified = _verify(request, _check_member(ca))
    assert verified.peer == "m-1"
    assert verified.params == {"csr": "abc", "x": "y"}
    assert verified.context == ctx


@pytest.mark.parametrize("curve", [ec.SECP256R1(), ec.SECP384R1()])
def test_service_request_round_trip(ca, curve):
    key, cert = _service(ca, "arbiter", ec.generate_private_key(curve))
    _, request = _request(key, cert, ctx=_ctx())
    assert _verify(request, _check_service(ca, {"arbiter"})).peer == "arbiter"


def test_empty_params_allowed(ca, member):
    _, request = _request(*member, params={})
    assert _verify(request, _check_member(ca)).params == {}


def test_method_is_normalised(ca, member):
    ctx = RequestContext.new(AUD, "post", PATH, now=NOW)
    _, request = _request(*member, ctx=ctx)
    assert _verify(request, _check_member(ca), method="post").context.method == "POST"


# --- Pedidos: assinatura e ligação ao destino ---

def test_invalid_signature_rejected(ca, member):
    _, request = _request(*member)
    request["auth"]["signature"] = _flip(request["auth"]["signature"])
    with pytest.raises(ChannelAuthError, match="Assinatura"):
        _verify(request, _check_member(ca))


@pytest.mark.parametrize("change", [
    lambda p: p.update(a="2"),           # valor alterado
    lambda p: p.update(b="novo"),        # parâmetro acrescentado
    lambda p: p.pop("a"),                # parâmetro retirado
])
def test_tampered_params_rejected(ca, member, change):
    _, request = _request(*member)
    change(request["params"])
    with pytest.raises(ChannelAuthError, match="Assinatura"):
        _verify(request, _check_member(ca))


@pytest.mark.parametrize("field", ["timestamp", "nonce"])
def test_tampered_auth_fields_rejected(ca, member, field):
    _, request = _request(*member)
    request["auth"][field] = request["auth"][field] + 1 if field == "timestamp" else "0" * 32
    with pytest.raises(ChannelAuthError, match="Assinatura"):
        _verify(request, _check_member(ca))


@pytest.mark.parametrize("where", [
    {"audience": "arbiter"}, {"method": "GET"}, {"path": "/batch"},
])
def test_request_bound_to_audience_method_and_path(ca, member, where):
    _, request = _request(*member)
    with pytest.raises(ChannelAuthError, match="Assinatura"):
        _verify(request, _check_member(ca), **where)


def test_certificate_swapped_for_another_members(ca, member):
    _, request = _request(*member)
    _, other_cert = _member(ca, "m-2")
    request["auth"]["certificate"] = other_cert.public_bytes(Encoding.PEM).decode()
    with pytest.raises(ChannelAuthError, match="Assinatura"):
        _verify(request, _check_member(ca))


# --- Pedidos: hora e repetição ---

def test_repeated_nonce_rejected(ca, member):
    guard = NonceGuard()
    _, request = _request(*member)
    _verify(request, _check_member(ca), guard)
    with pytest.raises(ChannelAuthError, match="repetido"):
        _verify(copy.deepcopy(request), _check_member(ca), guard)


@pytest.mark.parametrize("delta", [-61, 61])
def test_timestamp_outside_window_rejected(ca, member, delta):
    _, request = _request(*member)
    with pytest.raises(ChannelAuthError, match="janela"):
        _verify(request, _check_member(ca), now=NOW + delta)


@pytest.mark.parametrize("delta", [-60, 60])
def test_timestamp_at_window_edge_accepted(ca, member, delta):
    _, request = _request(*member)
    _verify(request, _check_member(ca), now=NOW + delta)


def test_replay_after_window_rejected_by_time(ca, member):
    guard = NonceGuard()
    _, request = _request(*member)
    _verify(request, _check_member(ca), guard)
    with pytest.raises(ChannelAuthError, match="janela"):
        _verify(request, _check_member(ca), guard, now=NOW + 120)


def test_forged_request_does_not_consume_nonce(ca, member):
    guard = NonceGuard()
    _, request = _request(*member)
    forged = copy.deepcopy(request)
    forged["params"]["a"] = "forjado"
    with pytest.raises(ChannelAuthError):
        _verify(forged, _check_member(ca), guard)
    _verify(request, _check_member(ca), guard)  # o legítimo continua a passar


def test_guard_fails_closed_when_full(ca, member):
    guard = NonceGuard(max_entries=2)
    for _ in range(2):
        _verify(_request(*member)[1], _check_member(ca), guard)
    with pytest.raises(ChannelAuthError, match="Demasiados"):
        _verify(_request(*member)[1], _check_member(ca), guard)


def test_guard_forgets_old_nonces():
    guard = NonceGuard(max_entries=1)
    guard.check(NOW, "a" * 32, now=NOW)
    guard.check(NOW + 100, "b" * 32, now=NOW + 100)  # o primeiro já saiu da janela


# --- Pedidos: certificado ---

def test_revoked_member_rejected(tmp_path):
    ca = CertificateAuthority.bootstrap(tmp_path / "ca", "pw")
    key, cert = _member(ca)
    ca.revoke(cert.serial_number)
    _, request = _request(key, cert)
    with pytest.raises(ChannelAuthError, match="Certificado recusado"):
        _verify(request, _check_member(ca, ca.issue_crl()))


def test_certificate_from_other_ca_rejected(ca, other_ca):
    _, request = _request(*_member(other_ca))
    with pytest.raises(ChannelAuthError, match="Certificado recusado"):
        _verify(request, _check_member(ca))


def test_service_certificate_not_accepted_as_member(ca, coordinator):
    _, request = _request(*coordinator)
    with pytest.raises(ChannelAuthError, match="Certificado recusado"):
        _verify(request, _check_member(ca))


def test_member_certificate_not_accepted_as_service(ca, member):
    _, request = _request(*member)
    with pytest.raises(ChannelAuthError, match="Certificado recusado"):
        _verify(request, _check_service(ca))


@pytest.mark.parametrize("answer", ["", None, 5])
def test_check_certificate_must_return_a_name(ca, member, answer):
    _, request = _request(*member)
    with pytest.raises(ChannelAuthError):
        _verify(request, lambda cert: answer)


def test_untrusted_certificate_is_checked_after_signature(member):
    """Assinatura inválida não chega a chamar check_certificate."""
    called = []
    _, request = _request(*member)
    request["params"]["a"] = "x"
    with pytest.raises(ChannelAuthError, match="Assinatura"):
        _verify(request, lambda cert: called.append(cert) or "m-1")
    assert not called


# --- Pedidos: chaves ---

def test_key_must_match_certificate(member):
    _, cert = member
    with pytest.raises(ValueError, match="não corresponde"):
        _request(ed25519.Ed25519PrivateKey.generate(), cert)


def test_rsa_cannot_sign(ca):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    with pytest.raises(ChannelAuthError):
        ch._sign(key, b"x")
    with pytest.raises(ChannelAuthError):
        ch._verify(key.public_key(), b"x", b"x")


def test_unsupported_curve_rejected():
    key = ec.generate_private_key(ec.SECP521R1())
    with pytest.raises(ChannelAuthError, match="Curva"):
        ch._sign(key, b"x")


# --- Pedidos: forma ---

def _good_request(member):
    return _request(*member)[1]


@pytest.mark.parametrize("mutate", [
    lambda r: r.pop("auth"),
    lambda r: r.update(extra=1),
    lambda r: r.update(params=[]),
    lambda r: r["params"].update(n=5),
    lambda r: r["params"].update({"": "x"}),
    lambda r: r["params"].update({f"p{i}": "x" for i in range(ch.MAX_PARAMS + 1)}),
    lambda r: r["params"].update(big="x" * (ch.MAX_PARAM_LEN + 1)),
    lambda r: r["auth"].pop("nonce"),
    lambda r: r["auth"].update(extra="x"),
    lambda r: r["auth"].update(nonce="ABC"),
    lambda r: r["auth"].update(nonce="g" * 32),
    lambda r: r["auth"].update(timestamp=True),
    lambda r: r["auth"].update(timestamp=-1),
    lambda r: r["auth"].update(timestamp="1"),
    lambda r: r["auth"].update(signature=5),
    lambda r: r["auth"].update(signature="não é base64!"),
    lambda r: r["auth"].update(certificate="lixo"),
    lambda r: r["auth"].update(certificate="x" * (ch.MAX_CERT_LEN + 1)),
])
def test_malformed_requests_rejected(ca, member, mutate):
    request = _good_request(member)
    mutate(request)
    with pytest.raises(ChannelError):
        _verify(request, _check_member(ca))


@pytest.mark.parametrize("request_obj", [None, [], "texto", {}])
def test_non_object_requests_rejected(ca, request_obj):
    with pytest.raises(ChannelError):
        _verify(request_obj, _check_member(ca))


@pytest.mark.parametrize("args", [
    ("", METHOD, PATH), ("coord inator", METHOD, PATH), (AUD, "PUT", PATH), (AUD, METHOD, ""),
])
def test_invalid_context_rejected(args):
    with pytest.raises(ChannelError):
        RequestContext.new(*args)


def test_nonces_are_random():
    assert len({_ctx().nonce for _ in range(50)}) == 50


# --- Respostas ---

def test_response_round_trip(ca, member, coordinator):
    ctx, _ = _request(*member)
    response = _response(ctx, *coordinator)
    verified = ch.verify_signed_response(response, ctx, check_certificate=_check_service(ca), now=NOW)
    assert (verified.status, verified.params, verified.peer) == (200, {"member_id": "m-1"}, "coordinator")


def test_response_verified_with_pinned_key(member, coordinator):
    ctx, _ = _request(*member)
    key, cert = coordinator
    check = ch.pin_public_key(key.public_key(), "coordinator")
    assert ch.verify_signed_response(_response(ctx, key, cert), ctx,
                                     check_certificate=check, now=NOW).peer == "coordinator"


def test_error_responses_are_signed_too(ca, member, coordinator):
    ctx, _ = _request(*member)
    response = _response(ctx, *coordinator, status=403, params={"error": "código inválido"})
    verified = ch.verify_signed_response(response, ctx, check_certificate=_check_service(ca), now=NOW)
    assert verified.status == 403


@pytest.mark.parametrize("change", [
    lambda r: r.update(status=403),
    lambda r: r["params"].update(member_id="m-atacante"),
    lambda r: r["params"].update(extra="x"),
    lambda r: r["auth"].update(timestamp=r["auth"]["timestamp"] + 1),
    lambda r: r["auth"].update(signature=_flip(r["auth"]["signature"])),
])
def test_tampered_response_rejected(ca, member, coordinator, change):
    ctx, _ = _request(*member)
    response = _response(ctx, *coordinator)
    change(response)
    with pytest.raises(ChannelAuthError):
        ch.verify_signed_response(response, ctx, check_certificate=_check_service(ca), now=NOW)


def test_old_response_rejected_for_new_request(ca, member, coordinator):
    old_ctx, _ = _request(*member)
    response = _response(old_ctx, *coordinator)
    new_ctx, _ = _request(*member)
    with pytest.raises(ChannelAuthError, match="Assinatura"):
        ch.verify_signed_response(response, new_ctx, check_certificate=_check_service(ca), now=NOW)


def test_response_bound_to_path(ca, member, coordinator):
    ctx, _ = _request(*member)
    response = _response(ctx, *coordinator)
    other = RequestContext(ctx.audience, ctx.method, "/batch", ctx.timestamp, ctx.nonce)
    with pytest.raises(ChannelAuthError, match="Assinatura"):
        ch.verify_signed_response(response, other, check_certificate=_check_service(ca), now=NOW)


def test_response_from_other_key_rejected_by_pin(ca, member, coordinator):
    ctx, _ = _request(*member)
    impostor = _service(ca, "arbiter")  # certificado válido da mesma CA, mas não é o Coordinator
    check = ch.pin_public_key(coordinator[0].public_key(), "coordinator")
    with pytest.raises(ChannelAuthError, match="diferente"):
        ch.verify_signed_response(_response(ctx, *impostor), ctx, check_certificate=check, now=NOW)


def test_response_from_wrong_service_rejected(ca, member):
    ctx, _ = _request(*member)
    with pytest.raises(ChannelAuthError, match="recusado"):
        ch.verify_signed_response(_response(ctx, *_service(ca, "gateway")), ctx,
                                  check_certificate=_check_service(ca), now=NOW)


def test_unsigned_error_rejected(member):
    ctx, _ = _request(*member)
    with pytest.raises(ChannelAuthError, match="sem assinatura"):
        ch.verify_signed_response(ch.unsigned_error(403, "não"), ctx,
                                  check_certificate=lambda c: "x", now=NOW)


@pytest.mark.parametrize("delta", [-61, 61])
def test_response_outside_window_rejected(ca, member, coordinator, delta):
    ctx, _ = _request(*member)
    response = _response(ctx, *coordinator)
    with pytest.raises(ChannelAuthError, match="janela"):
        ch.verify_signed_response(response, ctx, check_certificate=_check_service(ca), now=NOW + delta)


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(status=True),
    lambda r: r.update(status=99),
    lambda r: r.update(status="200"),
    lambda r: r.update(params={"n": 1}),
    lambda r: r["auth"].update(nonce="x"),
    lambda r: r["auth"].update(certificate="lixo"),
    lambda r: r["auth"].update(signature="!!"),
    lambda r: r["auth"].update(timestamp=-5),
])
def test_malformed_response_rejected(ca, member, coordinator, mutate):
    ctx, _ = _request(*member)
    response = _response(ctx, *coordinator)
    mutate(response)
    with pytest.raises(ChannelAuthError):
        ch.verify_signed_response(response, ctx, check_certificate=_check_service(ca), now=NOW)


@pytest.mark.parametrize("status", [99, 600, True])
def test_build_response_rejects_bad_status(member, coordinator, status):
    ctx, _ = _request(*member)
    with pytest.raises(ValueError):
        _response(ctx, *coordinator, status=status)


# --- Partes secretas ---

def test_part_round_trip(transport):
    sk, pk = transport
    ctx = _ctx()
    sealed = ch.seal_part(pk, ch.LABEL_ENROLL, b"CODIGO-123", ctx)
    assert b"CODIGO-123" not in base64.b64decode(sealed)
    assert ch.open_part(sk, ch.LABEL_ENROLL, sealed, ctx) == b"CODIGO-123"


@pytest.mark.parametrize("label", sorted(ch.PART_LABELS))
def test_part_label_separation(transport, label):
    sk, pk = transport
    ctx = _ctx()
    sealed = ch.seal_part(pk, label, b"segredo", ctx)
    assert ch.open_part(sk, label, sealed, ctx) == b"segredo"
    for other in ch.PART_LABELS - {label}:
        with pytest.raises(ChannelAuthError):
            ch.open_part(sk, other, sealed, ctx)


@pytest.mark.parametrize("label", [b"FED-KC-v1", b"FED-ENROLL-v2", b""])
def test_unknown_label_rejected(transport, label):
    sk, pk = transport
    with pytest.raises(ValueError, match="Label"):
        ch.seal_part(pk, label, b"x", _ctx())
    with pytest.raises(ValueError, match="Label"):
        ch.open_part(sk, label, "AAAA", _ctx())


@pytest.mark.parametrize("change", [
    lambda c: RequestContext(c.audience, c.method, c.path, c.timestamp, "0" * 32),  # outro pedido
    lambda c: RequestContext("arbiter", c.method, c.path, c.timestamp, c.nonce),
    lambda c: RequestContext(c.audience, c.method, "/batch", c.timestamp, c.nonce),
    lambda c: RequestContext(c.audience, "GET", c.path, c.timestamp, c.nonce),
])
def test_part_bound_to_request(transport, change):
    sk, pk = transport
    ctx = _ctx()
    sealed = ch.seal_part(pk, ch.LABEL_BATCH, b"pk_E...", ctx)
    with pytest.raises(ChannelAuthError):
        ch.open_part(sk, ch.LABEL_BATCH, sealed, change(ctx))


def test_part_wrong_private_key(transport):
    _, pk = transport
    other_sk, _ = generate_rsa_keypair()
    ctx = _ctx()
    with pytest.raises(ChannelAuthError):
        ch.open_part(other_sk, ch.LABEL_ENROLL, ch.seal_part(pk, ch.LABEL_ENROLL, b"x", ctx), ctx)


def test_part_tampered_rejected(transport):
    sk, pk = transport
    ctx = _ctx()
    sealed = _flip(ch.seal_part(pk, ch.LABEL_ENROLL, b"x", ctx))
    with pytest.raises(ChannelAuthError):
        ch.open_part(sk, ch.LABEL_ENROLL, sealed, ctx)


@pytest.mark.parametrize("sealed", ["não é base64!", "", "AAAA", 5])
def test_part_malformed_rejected(transport, sealed):
    sk, _ = transport
    with pytest.raises((ChannelError, ChannelAuthError)):
        ch.open_part(sk, ch.LABEL_ENROLL, sealed, _ctx())


def test_part_rejects_small_rsa_key():
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(ValueError):
        ch.seal_part(small.public_key(), ch.LABEL_ENROLL, b"x", _ctx())


def test_part_copied_into_another_members_request(ca, member, transport):
    """Outro membro copia o código cifrado para um pedido seu, com assinatura válida."""
    sk, pk = transport
    ctx, request = _request(*member, params={})
    sealed = ch.seal_part(pk, ch.LABEL_ENROLL, b"CODIGO-123", ctx)
    other_key, other_cert = _member(ca, "m-2")
    _, stolen = _request(other_key, other_cert, params={"code": sealed})
    verified = _verify(stolen, _check_member(ca))
    assert verified.peer == "m-2"
    with pytest.raises(ChannelAuthError):
        ch.open_part(sk, ch.LABEL_ENROLL, verified.params["code"], verified.context)


def test_credentials_in_response_for_member_key(ca, member, coordinator):
    """FED-CREDS-v1: o Coordinator cifra para a sk_enc do membro, ligado ao pedido de lote."""
    member_enc_sk, member_enc_pk = generate_rsa_keypair()
    ctx, request = _request(*member, ctx=_ctx(path="/batch"))
    verified = _verify(request, _check_member(ca), path="/batch")
    creds = ch.seal_part(member_enc_pk, ch.LABEL_CREDS, b"credenciais", verified.context)
    response = _response(verified.context, *coordinator, params={"creds": creds})
    got = ch.verify_signed_response(response, ctx, check_certificate=_check_service(ca), now=NOW)
    assert ch.open_part(member_enc_sk, ch.LABEL_CREDS, got.params["creds"], ctx) == b"credenciais"


def test_associated_data_differs_per_label_and_request():
    ctx = _ctx()
    values = {ch.part_associated_data(label, ctx) for label in ch.PART_LABELS}
    values.add(ch.part_associated_data(ch.LABEL_ENROLL, _ctx()))
    assert len(values) == len(ch.PART_LABELS) + 1


# --- Codificação ---

def test_signed_bytes_are_injective():
    """Os prefixos de comprimento impedem que ("ab", "c") e ("a", "bc") se confundam."""
    ctx = RequestContext(AUD, METHOD, PATH, NOW, "0" * 32)
    assert ch.request_signed_bytes(ctx, {"ab": "c"}) != ch.request_signed_bytes(ctx, {"a": "bc"})
    assert ch.request_signed_bytes(ctx, {"a": "1", "b": "2"}) == \
        ch.request_signed_bytes(ctx, {"b": "2", "a": "1"})


def test_request_and_response_domains_differ():
    ctx = RequestContext(AUD, METHOD, PATH, NOW, "0" * 32)
    assert ch.request_signed_bytes(ctx, {}).startswith(ch.DOMAIN_REQUEST)
    assert ch.response_signed_bytes(ctx, 200, NOW, {}).startswith(ch.DOMAIN_RESPONSE)


def test_request_signature_does_not_verify_as_response(ca, member):
    """Uma assinatura de pedido não serve como resposta (domínios diferentes)."""
    key, cert = member
    ctx, request = _request(key, cert, params={})
    fake = {"status": 200, "params": {},
            "auth": {"certificate": request["auth"]["certificate"], "timestamp": NOW,
                     "signature": request["auth"]["signature"]}}
    with pytest.raises(ChannelAuthError, match="Assinatura"):
        ch.verify_signed_response(fake, ctx, check_certificate=lambda c: "x", now=NOW)

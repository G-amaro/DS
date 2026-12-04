"""Chaves do Coordinator, guardadas na sua pasta (por omissão `pki/coordinator/`).

Ficheiros da pasta:

    root.cert.pem               raiz da CA, copiada fora de banda
    key.pem, cert.pem, chain.pem  chave P-256 e certificado de serviço (criados pelo
                                cliente da CA); assinam as respostas do canal e os pedidos à CA
    signing.key.pem             Ed25519: assina credenciais e diretório
    transport.key.pem           RSA-3072: abre as partes secretas do canal
    vault-N.key.pem             RSA-3072: cofre exterior, uma por geração (N = 1, 2, ...)
    arbiter.vault.pub.pem       chave pública de cofre do Arbiter (fora de banda)
    gateway.transport.pub.pem   chave pública de transporte do Gateway (fora de banda)

As chaves privadas ficam cifradas com a passphrase e com permissões 0600. Cada par tem
um só uso (separação de chaves). `init_keys` é idempotente e falha fechada: ou cria as
três chaves próprias, ou encontra-as todas, ou recusa um estado parcial sem tocar em nada.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from src.ca import client as ca_client
from src.common import crypto

SIGNING_KEY_FILE = 'signing.key.pem'
TRANSPORT_KEY_FILE = 'transport.key.pem'
VAULT_KEY_FILE = 'vault-{n}.key.pem'
ARBITER_VAULT_KEY_FILE = 'arbiter.vault.pub.pem'
GATEWAY_TRANSPORT_KEY_FILE = 'gateway.transport.pub.pem'

_VAULT_RE = re.compile(r"vault-([1-9][0-9]*)\.key\.pem")


class CoordinatorKeyError(Exception):
    """Chaves do Coordinator em falta, inválidas ou num estado inconsistente."""


@dataclass(frozen=True)
class CoordinatorKeys:
    identity: ca_client.ServiceIdentity
    signing_key: ed25519.Ed25519PrivateKey
    transport_key: rsa.RSAPrivateKey
    vault_keys: dict[int, rsa.RSAPrivateKey]
    arbiter_vault_public: rsa.RSAPublicKey
    gateway_transport_public: rsa.RSAPublicKey

    @property
    def current_vault_generation(self) -> int:
        """Geração mais recente da chave de cofre (a usada para selar cofres novos)."""
        return max(self.vault_keys)


def _vault_generation(folder) -> list[int]:
    """Gerações das chaves de cofre presentes (`vault-N.key.pem`), por ordem.

    Um ficheiro que comece por `vault-` mas não siga o formato é recusado.
    """
    folder = Path(folder)
    vault = []

    for ficheiro in folder.glob("vault-*"):
        resultado = _VAULT_RE.fullmatch(ficheiro.name)
        if resultado is None or not ficheiro.is_file():
            raise CoordinatorKeyError(f"Nome de chave de cofre inválido: {ficheiro.name}.")
        vault.append(int(resultado.group(1)))
    return sorted(vault)


def _write_new_private(path, data: bytes) -> None:
    """Escreve uma chave privada num ficheiro novo, 0600; nunca sobrescreve (O_EXCL)."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise CoordinatorKeyError(f"{Path(path).name} já existe; não é sobrescrito.") from None
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def init_keys(folder, passphrase) -> bool:
    """Cria as chaves próprias se não existir nenhuma. Devolve True se as criou.

    Todas presentes → False, sem alterar nada. Só algumas → CoordinatorKeyError.
    """
    if not passphrase:
        raise CoordinatorKeyError("As chaves do Coordinator têm de ser protegidas por uma passphrase.")

    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)

    tem_signing = (folder / SIGNING_KEY_FILE).exists()
    tem_transport = (folder / TRANSPORT_KEY_FILE).exists()
    tem_vault = bool(_vault_generation(folder))

    if tem_signing and tem_transport and tem_vault:
        return False
    if tem_signing or tem_transport or tem_vault:
        raise CoordinatorKeyError(
            "Estado parcial das chaves do Coordinator "
            f"(signing: {tem_signing}, transport: {tem_transport}, vault: {tem_vault}); "
            "não se regenera nada. Repor as chaves em falta a partir da cópia de segurança.")

    # Gerar e serializar tudo antes de escrever o primeiro ficheiro.
    signing_key, _ = crypto.generate_ed25519_keypair()
    transport_key, _ = crypto.generate_rsa_keypair()
    vault_key, _ = crypto.generate_rsa_keypair()
    signing = crypto.ed25519_private_to_pem(signing_key, passphrase)
    transport = crypto.rsa_private_to_pem(transport_key, passphrase)
    vault = crypto.rsa_private_to_pem(vault_key, passphrase)

    _write_new_private(folder / SIGNING_KEY_FILE, signing)
    _write_new_private(folder / TRANSPORT_KEY_FILE, transport)
    _write_new_private(folder / VAULT_KEY_FILE.format(n=1), vault)
    return True

def _read_private(path: Path, loader, passphrase: str):
    """Lê uma chave privada cifrada com `loader` (uma função `*_private_from_pem` do crypto.py).

    ValueError: passphrase errada, ficheiro corrompido, tipo ou tamanho errados.
    TypeError: a chave está gravada sem cifra (e foi dada uma passphrase).
    """
    if not path.is_file():
        raise CoordinatorKeyError(f"Falta {path.name}.")
    try:
        return loader(path.read_bytes(), passphrase)
    except (ValueError, TypeError) as exc:
        raise CoordinatorKeyError(
            f"Não foi possível abrir {path.name} (passphrase errada, ficheiro corrompido, "
            f"chave sem cifra ou de tipo errado): {exc}") from exc


def _read_public(path: Path):
    """Lê uma chave pública RSA (≥ 3072 bits) recebida fora de banda."""
    if not path.is_file():
        raise CoordinatorKeyError(
            f"Falta {path.name}: pedir a chave pública ao seu dono e copiá-la fora de banda.")
    try:
        return crypto.rsa_public_from_pem(path.read_bytes())
    except ValueError as exc:
        raise CoordinatorKeyError(f"{path.name} inválida: {exc}") from exc


def load_keys(folder, passphrase, socket_path=None) -> CoordinatorKeys:
    """Carrega as chaves e a identidade do Coordinator. Nunca cria chaves (isso é o init_keys).

    Ordem: chaves próprias, identidade de serviço (lida do disco ou, na 1.ª execução,
    pedida à CA por `socket_path`) e chaves públicas de fora de banda.
    """
    if not passphrase:
        raise CoordinatorKeyError("As chaves do Coordinator têm de ser protegidas por uma passphrase.")
    folder = Path(folder)

    signing = _read_private(folder / SIGNING_KEY_FILE, crypto.ed25519_private_from_pem, passphrase)
    transport = _read_private(folder / TRANSPORT_KEY_FILE, crypto.rsa_private_from_pem, passphrase)

    vault = {}
    for n in _vault_generation(folder):
        vault[n] = _read_private(folder / VAULT_KEY_FILE.format(n=n),
                                 crypto.rsa_private_from_pem, passphrase)
    if not vault:
        raise CoordinatorKeyError("Falta a chave de cofre (vault-N.key.pem).")

    try:
        if (folder / ca_client.CERT_FILE).exists():
            identity = ca_client.load_service_identity("coordinator", folder, passphrase)
        elif socket_path is not None:
            identity = ca_client.obtain_service_certificate("coordinator", folder, socket_path,
                                                            passphrase)
        else:
            raise CoordinatorKeyError(
                "Falta o certificado de serviço (cert.pem): arrancar com acesso à CA.")
    except ca_client.ClientError as exc:
        raise CoordinatorKeyError(f"Identidade de serviço: {exc}") from exc

    return CoordinatorKeys(
        identity=identity,
        signing_key=signing,
        transport_key=transport,
        vault_keys=vault,
        arbiter_vault_public=_read_public(folder / ARBITER_VAULT_KEY_FILE),
        gateway_transport_public=_read_public(folder / GATEWAY_TRANSPORT_KEY_FILE),
    )


def export_public_keys(keys: CoordinatorKeys) -> dict[str, bytes]:
    """Chaves públicas para o kit do membro (PEM SubjectPublicKeyInfo).

    signing   → verificar credenciais e diretório (Ed25519)
    transport → cifrar o código e as pk_E para o Coordinator (RSA)
    service   → fixar nas respostas do canal (chave do certificado, P-256); exporta-se a
                chave e não o certificado, que expira e pode ser renovado.
    """
    service = keys.identity.cert.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {
        "signing": crypto.ed25519_public_to_pem(keys.signing_key.public_key()),
        "transport": crypto.rsa_public_to_pem(keys.transport_key.public_key()),
        "service": service,
    }

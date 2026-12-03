"""Servidor local da CA: socket Unix, pedidos JSON, sem TLS (passo 5b, versão local).

Só transporte e autenticação: a autorização e o TOFU estão no `CAPolicy` (`policy.py`).
Aqui lê-se a mensagem, verifica-se a assinatura e a frescura dos pedidos assinados e
convertem-se as exceções `PolicyError` em códigos de resposta.

Arranque:

    FED_CA_DIR=pki/ca FED_CA_PASSPHRASE=... [FED_CA_SOCKET=pki/ca.sock] python -m src.ca.service

O socket fica, por omissão, em `<FED_CA_DIR>/ca.sock`. A tabela de serviços é
`FED_CA_SERVICES` (por omissão `<FED_CA_DIR>/services.json`); sem ela o servidor não arranca.

Operações (protocolo em `protocol.py`):

    service_certificate  {"name", "csr"}               sem assinatura, uma vez por nome (TOFU)
    member_certificate   {"member_id", "csr"}           assinado pelo Coordinator
    revoke               {"serial", "reason"?}          assinado pelo Coordinator
    crl                  {}                             assinado pelo Coordinator
    health               {}

Como nos diagramas, só o Coordinator fala com a CA sobre membros: pede os certificados
de login (CSR do membro), as revogações e a CRL, que depois entrega ao Arbiter e ao Kafka.

Segurança:
- O socket é criado com permissões 0660 (dono e grupo). Numa instalação com utilizadores
  de sistema separados, o grupo do socket diz quem pode ligar-se; na demonstração, com um
  só utilizador, não distingue entidades. Quem pede distingue-se pela assinatura.
- Pedido assinado: a assinatura é verificada com a chave do certificado enviado; depois a
  hora tem de estar a menos de MAX_SKEW segundos da hora da CA e o nonce não pode ter sido
  visto nessa janela (sem repetição de pedidos); por fim o `CAPolicy` valida o certificado
  (cadeia até à raiz, tipo e nome do serviço, revogação).
- Uma mensagem em cada sentido por ligação; até 32 KB; JSON sem campos repetidos.
- Número máximo de ligações em simultâneo, timeout por operação e prazo total por ligação,
  para que um processo local lento de propósito não ocupe a CA.
- Sem registo de pedidos; erros internos sem detalhes.
"""

from __future__ import annotations

import os
import signal
import socket
import socketserver
import stat
import threading
import time
from pathlib import Path
from typing import Mapping, Optional

from src.ca import policy, protocol
from src.ca.ca import CAError, CertificateAuthority
from src.ca.policy import CAPolicy, PolicyError
from src.ca.protocol import AuthError, ProtocolError

SOCKET_FILE = "ca.sock"
SOCKET_MODE = 0o660
MAX_SOCKET_PATH = 100         # sun_path tem 104 bytes no macOS e 108 no Linux
IO_TIMEOUT = 10.0             # segundos por operação no socket
CONNECTION_DEADLINE = 15.0    # segundos por ligação, da aceitação à resposta
MAX_CONNECTIONS = 32          # ligações em simultâneo (escala: meia dúzia de serviços)
MAX_SKEW = 60                 # segundos de diferença aceites na hora de um pedido assinado

# op -> (parâmetros obrigatórios, opcionais, precisa de assinatura)
OPERATIONS: dict[str, tuple[frozenset, frozenset, bool]] = {
    "service_certificate": (frozenset({"name", "csr"}), frozenset(), False),
    "member_certificate": (frozenset({"member_id", "csr"}), frozenset(), True),
    "revoke": (frozenset({"serial"}), frozenset({"reason"}), True),
    "crl": (frozenset(), frozenset(), True),
    "health": (frozenset(), frozenset(), False),
}


class ReplayGuard:
    """Recusa pedidos assinados fora da janela de hora ou com um nonce já visto.

    Os nonces só são guardados enquanto a hora do pedido estiver dentro da janela; depois
    disso o pedido já seria recusado pela hora, por isso podem ser esquecidos.
    """

    def __init__(self, max_skew: int = MAX_SKEW):
        self.max_skew = max_skew
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def check(self, timestamp: int, nonce: str, now: Optional[float] = None) -> None:
        now = int(time.time() if now is None else now)
        if abs(now - timestamp) > self.max_skew:
            raise AuthError("Hora do pedido fora da janela aceite.")
        with self._lock:
            for old, ts in list(self._seen.items()):
                if now - ts > self.max_skew:
                    del self._seen[old]
            if nonce in self._seen:
                raise AuthError("Pedido repetido (nonce já visto).")
            self._seen[nonce] = timestamp


def handle_request(policy: CAPolicy, guard: ReplayGuard, request: object,
                   now: Optional[float] = None) -> dict:
    """Trata um pedido já lido do socket e devolve a resposta (sem rede, para testar)."""
    try:
        op, params, auth = protocol.parse_request(request)
        spec = OPERATIONS.get(op)
        if spec is None:
            return {"status": 404, "error": "Operação desconhecida."}
        required, optional, signed = spec
        if not required <= set(params) <= required | optional:
            raise ProtocolError(f"Parâmetros de {op}: obrigatórios {sorted(required)}, "
                                f"opcionais {sorted(optional)}.")
        peer = None
        if signed:
            if auth is None:
                raise AuthError("Esta operação exige um pedido assinado.")
            peer = protocol.verify_request(op, params, auth)
            guard.check(auth["timestamp"], auth["nonce"], now)
        elif auth is not None:
            raise ProtocolError("Esta operação não é assinada.")
        return {"status": 200, **_run(policy, op, params, peer)}
    except ProtocolError as exc:
        return {"status": 400, "error": str(exc)}
    except AuthError as exc:
        return {"status": 403, "error": str(exc)}
    except PolicyError as exc:
        return {"status": exc.status, "error": str(exc)}
    except Exception:  # noqa: BLE001 - sem detalhes para o cliente
        return {"status": 500, "error": "Erro interno."}


def _run(policy: CAPolicy, op: str, params: dict[str, str], peer) -> dict:
    if op == "service_certificate":
        return policy.request_service_certificate(params["name"], params["csr"])
    if op == "member_certificate":
        return policy.issue_member_certificate(peer, params["member_id"], params["csr"])
    if op == "revoke":
        return {"crl": policy.revoke_member(peer, params["serial"], params.get("reason", "unspecified"))}
    if op == "crl":
        return {"crl": policy.current_crl(peer)}
    return {"state": "ok"}  # health


# --- Ligações ---

class _Watchdog:
    """Corta a ligação se ela passar do prazo total.

    Usa uma cópia própria do descritor (`dup`): o `shutdown` atua sobre a ligação, seja
    qual for o descritor, e a cópia só é fechada em `stop()`. Assim o corte nunca atinge
    um descritor que a thread da ligação já fechou e o sistema reutilizou.
    """

    def __init__(self, sock: socket.socket, seconds: float):
        self._sock = sock.dup()
        self._lock = threading.Lock()
        self._stopped = False
        self._timer = threading.Timer(seconds, self._cut)
        self._timer.daemon = True
        self._timer.start()

    def _cut(self) -> None:
        with self._lock:
            if self._stopped:
                return
            try:
                self._sock.shutdown(socket.SHUT_RDWR)  # acorda a thread bloqueada em recv
            except OSError:
                pass

    def stop(self) -> None:
        self._timer.cancel()
        with self._lock:
            self._stopped = True
            self._sock.close()


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            request = protocol.read_message(self.request)
        except ProtocolError as exc:
            response = {"status": 400, "error": str(exc)}
        except OSError:
            return  # timeout, prazo ou ligação fechada: não há a quem responder
        else:
            response = handle_request(self.server.policy, self.server.guard, request)
        try:
            protocol.write_message(self.request, response)
        except (OSError, ProtocolError):
            pass


def _prepare_socket_path(path: Path) -> None:
    """Remove um socket antigo (de um arranque anterior); recusa se outra CA estiver a escutar."""
    if len(os.fsencode(str(path))) > MAX_SOCKET_PATH:
        raise CAError(f"Caminho do socket demasiado longo (máx. {MAX_SOCKET_PATH} bytes): {path}")
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(mode):
        raise CAError(f"{path} já existe e não é um socket.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1.0)
        try:
            probe.connect(str(path))
        except (ConnectionRefusedError, FileNotFoundError):
            path.unlink(missing_ok=True)  # resto de um arranque anterior
            return
    raise CAError(f"Já há uma CA a escutar em {path}.")


class CAUnixServer(socketserver.ThreadingUnixStreamServer):
    """Servidor da CA num socket Unix: uma thread por ligação, com limite e prazos."""

    daemon_threads = True

    def __init__(self, path, policy: CAPolicy, *, max_connections: int = MAX_CONNECTIONS,
                 io_timeout: float = IO_TIMEOUT, deadline: float = CONNECTION_DEADLINE,
                 max_skew: int = MAX_SKEW):
        self.path = Path(path)
        _prepare_socket_path(self.path)
        self.policy = policy
        self.guard = ReplayGuard(max_skew)
        self.io_timeout = io_timeout
        self.deadline = deadline
        self._slots = threading.BoundedSemaphore(max_connections)
        super().__init__(str(self.path), _Handler)

    def server_bind(self) -> None:
        # Cria o ficheiro já com 0660: não há instante em que outros o possam abrir.
        old = os.umask(0o777 & ~SOCKET_MODE)
        try:
            super().server_bind()
        finally:
            os.umask(old)
        os.chmod(self.path, SOCKET_MODE)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)  # cheio: fecha logo, sem resposta
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        watchdog = _Watchdog(request, self.deadline)
        try:
            request.settimeout(self.io_timeout)
            self.finish_request(request, client_address)
        except Exception:  # noqa: BLE001 - nunca imprimir nada
            pass
        finally:
            watchdog.stop()
            self.shutdown_request(request)
            self._slots.release()

    def handle_error(self, request, client_address) -> None:
        pass  # sem registo

    def server_close(self) -> None:
        super().server_close()
        try:
            if stat.S_ISSOCK(self.path.lstat().st_mode):
                self.path.unlink()
        except FileNotFoundError:
            pass


# --- Arranque ---

def load_from_env(environ: Mapping[str, str] = os.environ) -> CAUnixServer:
    """Arranca a CA a partir das variáveis FED_CA_*; a tabela de serviços é lida antes do bootstrap."""
    directory = environ.get("FED_CA_DIR")
    passphrase = environ.get("FED_CA_PASSPHRASE")
    if not directory:
        raise CAError("Falta FED_CA_DIR.")
    if not passphrase:
        raise CAError("Falta FED_CA_PASSPHRASE.")
    directory = Path(directory)
    # A tabela de serviços é lida antes do arranque: sem ela não se cria nada.
    services = policy.load_services(environ.get("FED_CA_SERVICES") or directory / policy.SERVICES_FILE)
    socket_path = Path(environ.get("FED_CA_SOCKET") or directory / SOCKET_FILE)
    _prepare_socket_path(socket_path)  # falha antes de criar chaves se o caminho não servir
    ca = CertificateAuthority.bootstrap(directory, passphrase)
    return CAUnixServer(socket_path, CAPolicy(ca, services))


def _stop(signum, frame) -> None:
    raise KeyboardInterrupt  # SIGTERM fecha como Ctrl+C: o socket é apagado


def main() -> None:
    signal.signal(signal.SIGTERM, _stop)
    server = load_from_env()
    os.environ.pop("FED_CA_PASSPHRASE", None)  # não passa para processos filhos
    print(f"CA local em {server.path}", flush=True)
    print(f"Impressão digital da raiz (confirmar fora de banda): {server.policy.ca.fingerprint}",
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

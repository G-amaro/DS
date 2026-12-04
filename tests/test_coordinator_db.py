"""Testes da BD do Coordinator (src/coordinator/db.py + schema.sql) em PostgreSQL.

Precisam de um PostgreSQL a correr e do URL de uma BD de testes em FED_TEST_DB, por exemplo:

    export FED_TEST_DB=postgresql://localhost/fed_coordinator_test

Sem FED_TEST_DB, os testes são marcados como "skipped" (não falham, mas também não provam
nada). Cada teste corre num esquema PostgreSQL próprio, criado e apagado pelo teste, por
isso não deixam nada na BD nem se influenciam uns aos outros.

As restrições (únicos, chaves estrangeiras, estados válidos) têm de ser da BD e não do
código: cada teste insere com SQL direto e espera o erro do PostgreSQL.
"""

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone

import pytest

psycopg = pytest.importorskip("psycopg")
from psycopg import errors  # noqa: E402

from src.coordinator import db  # noqa: E402
from src.coordinator.db import (MEMBER_ACTIVE, MEMBER_REVOKED, create_schema,  # noqa: E402
                                hash_enrollment_code)

URL = os.environ.get("FED_TEST_DB")
pytestmark = pytest.mark.skipif(not URL, reason="FED_TEST_DB não definido (PostgreSQL de testes)")

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
EPOCH = 41_168  # uma época qualquer (segundos Unix // 43200)
TABLES = {"members", "enrollment_codes", "issued_epochs"}


# --- Auxiliares ---

@pytest.fixture
def conn():
    """Ligação com um esquema temporário só deste teste (search_path aponta para ele)."""
    schema = "t_" + secrets.token_hex(6)  # gerado aqui, só hexadecimal: seguro no SQL
    connection = db.connect(URL)
    connection.execute(f"CREATE SCHEMA {schema}")
    connection.execute(f"SET search_path TO {schema}")
    connection.commit()
    try:
        create_schema(connection)
        yield connection
    finally:
        connection.rollback()
        connection.execute(f"DROP SCHEMA {schema} CASCADE")
        connection.commit()
        connection.close()


def add_member(conn, member_id="m-1", serial="0a1b", key=b"der-1", status=MEMBER_ACTIVE,
               enrolled_at=NOW, revoked_at=None):
    conn.execute(
        "INSERT INTO members (member_id, cert_serial, enc_public_key, status, enrolled_at,"
        " revoked_at) VALUES (%s, %s, %s, %s, %s, %s)",
        (member_id, serial, key, status, enrolled_at, revoked_at))


def add_epoch(conn, member_id="m-1", epoch_id=EPOCH):
    conn.execute("INSERT INTO issued_epochs (member_id, epoch_id) VALUES (%s, %s)",
                 (member_id, epoch_id))


def add_code(conn, code_hash=None, created_at=NOW, expires_at=NOW + timedelta(days=7)):
    code_hash = hash_enrollment_code("CODIGO-123") if code_hash is None else code_hash
    conn.execute("INSERT INTO enrollment_codes (code_hash, created_at, expires_at)"
                 " VALUES (%s, %s, %s)", (code_hash, created_at, expires_at))


def fails(conn, error, action):
    """`action` tem de falhar com `error`; a transação falhada é desfeita a seguir."""
    with pytest.raises(error):
        action()
    conn.rollback()


def columns(conn, table):
    rows = conn.execute(
        "SELECT column_name, is_nullable FROM information_schema.columns"
        " WHERE table_schema = current_schema() AND table_name = %s", (table,)).fetchall()
    return {name: nullable == "YES" for name, nullable in rows}


def column_types(conn, table):
    rows = conn.execute(
        "SELECT column_name, data_type FROM information_schema.columns"
        " WHERE table_schema = current_schema() AND table_name = %s", (table,)).fetchall()
    return dict(rows)


# --- Esquema ---

def test_schema_has_the_three_tables(conn):
    rows = conn.execute("SELECT table_name FROM information_schema.tables"
                        " WHERE table_schema = current_schema()").fetchall()
    assert {r[0] for r in rows} >= TABLES


def test_create_schema_is_idempotent(conn):
    add_member(conn)
    conn.commit()
    create_schema(conn)  # segunda vez: não falha nem apaga dados
    assert conn.execute("SELECT count(*) FROM members").fetchone()[0] == 1


def test_no_column_stores_pk_e(conn):
    """Regra: o Coordinator nunca guarda pk_E (só o par (member_id, epoch_id))."""
    for table in TABLES:
        for name in columns(conn, table):
            flat = name.lower().replace("_", "")
            assert "pke" not in flat and "epochkey" not in flat, f"{table}.{name}"


def test_enrollment_code_is_not_stored_in_clear(conn):
    cols = columns(conn, "enrollment_codes")
    assert "code" not in cols and "code_hash" in cols


@pytest.mark.parametrize("table, expected", [
    ("members", {"member_id": False, "cert_serial": False, "enc_public_key": False,
                 "status": False, "enrolled_at": False, "revoked_at": True}),
    ("enrollment_codes", {"code_hash": False, "created_at": False, "expires_at": False}),
    ("issued_epochs", {"id": False, "member_id": False, "epoch_id": False}),
])
def test_columns_and_nullability(conn, table, expected):
    """Nome de cada coluna e se aceita NULL (True) ou é obrigatória (False)."""
    assert columns(conn, table) == expected


def test_issued_epochs_stores_no_time(conn):
    """Minimização: a hora a que cada membro pediu credenciais não é guardada."""
    types = column_types(conn, "issued_epochs")
    assert not any("time" in t or "date" in t for t in types.values()), types


def test_code_is_not_linked_to_member(conn):
    """Minimização: nenhuma coluna liga o código de inscrição ao membro que o usou."""
    assert "member_id" not in columns(conn, "enrollment_codes")
    rows = conn.execute(
        "SELECT count(*) FROM information_schema.table_constraints"
        " WHERE table_schema = current_schema() AND table_name = 'enrollment_codes'"
        " AND constraint_type = 'FOREIGN KEY'").fetchone()
    assert rows[0] == 0


def test_module_opens_no_connection_on_import():
    """A ligação é criada por quem chama (connect): nada de BD global ao importar o módulo."""
    assert not any(isinstance(v, psycopg.Connection) for v in vars(db).values())


# --- members ---

def test_insert_and_read_member(conn):
    add_member(conn)
    conn.commit()
    row = conn.execute("SELECT cert_serial, enc_public_key, status, enrolled_at, revoked_at"
                       " FROM members WHERE member_id = %s", ("m-1",)).fetchone()
    assert row[0] == "0a1b"
    assert bytes(row[1]) == b"der-1"
    assert row[2] == MEMBER_ACTIVE
    assert row[3] == NOW and row[3].tzinfo is not None  # TIMESTAMPTZ devolve a hora com fuso
    assert row[4] is None


def test_status_values():
    assert (MEMBER_ACTIVE, MEMBER_REVOKED) == ("active", "revoked")


def test_revoked_member_accepted(conn):
    add_member(conn, status=MEMBER_REVOKED, revoked_at=NOW + timedelta(days=1))
    conn.commit()


@pytest.mark.parametrize("status", ["ativo", "", "ACTIVE", "suspended"])
def test_invalid_status_rejected(conn, status):
    fails(conn, errors.CheckViolation, lambda: add_member(conn, status=status))


def test_duplicate_member_id_rejected(conn):
    add_member(conn)
    fails(conn, errors.UniqueViolation, lambda: add_member(conn, serial="ffff", key=b"der-2"))


def test_duplicate_cert_serial_rejected(conn):
    add_member(conn)
    fails(conn, errors.UniqueViolation, lambda: add_member(conn, "m-2", key=b"der-2"))


def test_duplicate_enc_public_key_rejected(conn):
    """Dois membros com a mesma chave RSA receberiam as mesmas K_c: não pode acontecer."""
    add_member(conn)
    fails(conn, errors.UniqueViolation, lambda: add_member(conn, "m-2", serial="ffff"))


@pytest.mark.parametrize("field", ["serial", "key", "status", "enrolled_at"])
def test_member_required_fields(conn, field):
    fails(conn, errors.NotNullViolation, lambda: add_member(conn, **{field: None}))


def test_member_id_too_long_rejected(conn):
    fails(conn, errors.StringDataRightTruncation, lambda: add_member(conn, "m" * 65))


# --- issued_epochs: no máximo uma credencial por membro e época ---

def test_issued_epoch_recorded(conn):
    add_member(conn)
    add_epoch(conn)
    conn.commit()
    rows = conn.execute("SELECT member_id, epoch_id FROM issued_epochs").fetchall()
    assert rows == [("m-1", EPOCH)]


def test_issued_epoch_id_is_generated(conn):
    add_member(conn)
    add_epoch(conn)
    add_epoch(conn, epoch_id=EPOCH + 1)
    ids = [r[0] for r in conn.execute("SELECT id FROM issued_epochs ORDER BY id").fetchall()]
    assert len(set(ids)) == 2


def test_issued_epoch_id_cannot_be_chosen(conn):
    """GENERATED ALWAYS: quem insere não escolhe o id."""
    add_member(conn)
    fails(conn, errors.GeneratedAlways, lambda: conn.execute(
        "INSERT INTO issued_epochs (id, member_id, epoch_id) VALUES (1, 'm-1', 1)"))


def test_same_member_same_epoch_rejected(conn):
    add_member(conn)
    add_epoch(conn)
    conn.commit()
    fails(conn, errors.UniqueViolation, lambda: add_epoch(conn))


def test_concurrent_batches_same_epoch_rejected(conn):
    """Dois pedidos de lote em paralelo (duas ligações): a BD recusa o segundo.

    Ambos "verificam" que o par não existe antes de inserir; só a restrição UNIQUE os separa.
    """
    add_member(conn)
    conn.commit()
    schema = conn.execute("SELECT current_schema()").fetchone()[0]
    with db.connect(URL) as other:
        other.execute(f"SET search_path TO {schema}")
        for c in (conn, other):  # os dois veem que ainda não há credencial
            assert c.execute("SELECT count(*) FROM issued_epochs WHERE member_id = 'm-1'"
                             " AND epoch_id = %s", (EPOCH,)).fetchone()[0] == 0
        add_epoch(conn)
        conn.commit()
        fails(other, errors.UniqueViolation, lambda: add_epoch(other))
    assert conn.execute("SELECT count(*) FROM issued_epochs").fetchone()[0] == 1


def test_same_member_other_epochs_accepted(conn):
    add_member(conn)
    for i in range(6):
        add_epoch(conn, epoch_id=EPOCH + i)
    conn.commit()


def test_other_member_same_epoch_accepted(conn):
    add_member(conn)
    add_member(conn, "m-2", serial="ffff", key=b"der-2")
    add_epoch(conn, "m-1")
    add_epoch(conn, "m-2")
    conn.commit()


def test_issued_epoch_requires_existing_member(conn):
    fails(conn, errors.ForeignKeyViolation, lambda: add_epoch(conn, "nao-existe"))


def test_negative_epoch_rejected(conn):
    add_member(conn)
    fails(conn, errors.CheckViolation, lambda: add_epoch(conn, epoch_id=-1))


@pytest.mark.parametrize("field", ["member_id", "epoch_id"])
def test_issued_epoch_required_fields(conn, field):
    add_member(conn)
    conn.commit()
    fails(conn, errors.NotNullViolation, lambda: add_epoch(conn, **{field: None}))


def test_member_with_credentials_cannot_be_deleted(conn):
    """Sem ON DELETE CASCADE: apagar um membro não pode apagar o registo das épocas emitidas."""
    add_member(conn)
    add_epoch(conn)
    conn.commit()
    fails(conn, errors.ForeignKeyViolation,
          lambda: conn.execute("DELETE FROM members WHERE member_id = 'm-1'"))


# --- enrollment_codes ---

def test_hash_enrollment_code():
    digest = hash_enrollment_code("CODIGO-123")
    assert digest == hashlib.sha256(b"CODIGO-123").digest()
    assert len(digest) == 32
    assert hash_enrollment_code("CODIGO-124") != digest


def _use_code(conn, code):
    """Como a inscrição vai usar o código: apagar a linha e saber se existia (RETURNING)."""
    return conn.execute("DELETE FROM enrollment_codes WHERE code_hash = %s RETURNING expires_at",
                        (hash_enrollment_code(code),)).fetchone()


def test_code_is_single_use_by_deletion(conn):
    add_code(conn)
    conn.commit()
    assert _use_code(conn, "CODIGO-123") is not None   # 1.º uso: a linha existia
    add_member(conn)                                     # na mesma transação
    conn.commit()
    assert _use_code(conn, "CODIGO-123") is None       # 2.º uso: já não existe
    assert _use_code(conn, "NUNCA-EXISTIU") is None    # igual a um código inventado
    assert conn.execute("SELECT count(*) FROM enrollment_codes").fetchone()[0] == 0


def test_failed_enrollment_keeps_the_code(conn):
    """Se a criação do membro falhar, o rollback devolve o código (pode tentar outra vez)."""
    add_member(conn)
    add_code(conn)
    conn.commit()
    assert _use_code(conn, "CODIGO-123") is not None
    with pytest.raises(errors.UniqueViolation):
        add_member(conn)                                 # member_id repetido: falha
    conn.rollback()
    assert conn.execute("SELECT count(*) FROM enrollment_codes").fetchone()[0] == 1


def test_duplicate_code_rejected(conn):
    add_code(conn)
    fails(conn, errors.UniqueViolation, lambda: add_code(conn))


@pytest.mark.parametrize("length", [0, 16, 31, 33, 64])
def test_code_hash_must_have_32_bytes(conn, length):
    fails(conn, errors.CheckViolation, lambda: add_code(conn, code_hash=b"x" * length))


@pytest.mark.parametrize("field", ["created_at", "expires_at"])
def test_code_required_fields(conn, field):
    fails(conn, errors.NotNullViolation, lambda: add_code(conn, **{field: None}))

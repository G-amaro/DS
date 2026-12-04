"""BD do Coordinator em PostgreSQL (driver psycopg 3, SQL escrito à mão em schema.sql).

O URL da BD vem de FED_COORDINATOR_DB e é lido só no ponto de entrada do serviço: este
módulo não abre ligações ao ser importado. Todas as consultas usam parâmetros (%s), nunca
valores colados no texto do SQL.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import psycopg

# Estados de um membro (a BD só aceita estes dois: ver o CHECK em schema.sql).
MEMBER_ACTIVE = "active"
MEMBER_REVOKED = "revoked"

SCHEMA_FILE = Path(__file__).with_name("schema.sql")


def hash_enrollment_code(code: str) -> bytes:
    """SHA-256 do código de inscrição (32 bytes). É isto que se guarda na BD."""

    return hashlib.sha256(code.encode("utf-8")).digest()


def connect(url: str) -> psycopg.Connection:
    """Abre uma ligação à BD (sem autocommit: as alterações só ficam com commit()).
    """
    return psycopg.connect(url)


def create_schema(conn: psycopg.Connection) -> None:
    """Cria as tabelas que faltam (idempotente: schema.sql só usa CREATE ... IF NOT EXISTS)."""

    texto = SCHEMA_FILE.read_text(encoding="utf-8")
    conn.execute(texto)
    conn.commit()


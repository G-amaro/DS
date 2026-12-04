-- Esquema da BD do Coordinator (PostgreSQL).
--
-- Minimização de dados: só se guarda o que alguma regra precisa. Nunca a pk_E; nenhuma
-- hora ligada aos pseudónimos (quando cada membro pediu credenciais); nenhuma ligação
-- entre o código de inscrição e o membro (o código é apagado quando é usado).

-- Membros inscritos. As horas aqui são sobre a identidade, não sobre os pseudónimos.
CREATE TABLE IF NOT EXISTS members (
     member_id       VARCHAR(64)    PRIMARY KEY,
     cert_serial     VARCHAR(64)    NOT NULL UNIQUE,
     enc_public_key  BYTEA          NOT NULL UNIQUE,
     status          VARCHAR(16)    NOT NULL CHECK (status IN ('active', 'revoked')),
     enrolled_at     TIMESTAMPTZ    NOT NULL,
     revoked_at      TIMESTAMPTZ
);


-- Códigos de inscrição por usar (só o SHA-256). Uso único: a linha é apagada na mesma
-- transação que cria o membro; um código usado e um código inexistente são recusados igual.
CREATE TABLE IF NOT EXISTS enrollment_codes (
    code_hash       BYTEA           PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    created_at      TIMESTAMPTZ     NOT NULL,
    expires_at      TIMESTAMPTZ     NOT NULL
);


-- Épocas para as quais cada membro já recebeu credencial (no máximo uma por época).
CREATE TABLE IF NOT EXISTS issued_epochs (
    id          BIGINT          PRIMARY KEY GENERATED ALWAYS AS IDENTITY,
    member_id   VARCHAR(64)     NOT NULL REFERENCES members (member_id),
    epoch_id    INTEGER         NOT NULL CHECK (epoch_id >= 0),
    UNIQUE (member_id, epoch_id)
);

"""Ligações PostgreSQL e esquema idempotente de cada nó e do coordenador."""

from __future__ import annotations

import json
import secrets

import psycopg
from psycopg.rows import dict_row

from gss.security import hash_password
from gss.seed import DEFAULT_RATES, USERS, accounts_for

NODE_SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    holder TEXT NOT NULL,
    region TEXT NOT NULL,
    city TEXT NOT NULL,
    balance_cents BIGINT NOT NULL CHECK (balance_cents >= 0),
    held_cents BIGINT NOT NULL DEFAULT 0 CHECK (held_cents >= 0),
    CHECK (held_cents <= balance_cents)
);
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS currency TEXT NOT NULL DEFAULT 'USD';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'customer';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS opening_cents BIGINT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS wal (
    txid TEXT NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    op TEXT NOT NULL CHECK (op IN ('debit', 'credit')),
    amount_cents BIGINT NOT NULL CHECK (amount_cents > 0),
    state TEXT NOT NULL CHECK (state IN ('PREPARED', 'COMMITTED', 'ABORTED')),
    payload_hash TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (txid, account_id)
);
CREATE TABLE IF NOT EXISTS outbox (
    id BIGSERIAL PRIMARY KEY,
    data TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS outbox_pending_idx ON outbox (id) WHERE delivered_at IS NULL;
CREATE TABLE IF NOT EXISTS node_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
)
"""

COORD_SCHEMA = """
CREATE TABLE IF NOT EXISTS app_users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'auditor'))
);
CREATE TABLE IF NOT EXISTS decisions (
    txid TEXT PRIMARY KEY,
    from_account TEXT NOT NULL,
    to_account TEXT NOT NULL,
    amount_cents BIGINT NOT NULL CHECK (amount_cents > 0),
    currency TEXT NOT NULL DEFAULT 'USD',
    kind TEXT NOT NULL CHECK (kind IN ('local', 'twopc')),
    state TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    phases TEXT NOT NULL DEFAULT '{}',
    legacy_status TEXT,
    dfs_status TEXT,
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS credit_currency TEXT;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS credit_cents BIGINT;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS fx_rate TEXT;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS purpose TEXT NOT NULL DEFAULT 'transfer';
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS reference TEXT;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS idempotency_key TEXT;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS requested_by TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS decisions_idem_idx ON decisions (idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS decisions_created_idx ON decisions (created_at DESC);
CREATE TABLE IF NOT EXISTS fx_rates (
    currency TEXT PRIMARY KEY,
    per_usd TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS region_leader (
    region TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    epoch BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS cluster_events (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT now(),
    level TEXT NOT NULL DEFAULT 'info',
    region TEXT,
    node_id TEXT,
    kind TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS node_control (
    node_id TEXT PRIMARY KEY,
    desired TEXT NOT NULL DEFAULT 'up'
)
"""


def exec_script(cur, sql: str) -> None:
    for part in sql.split(";"):
        statement = part.strip()
        if statement:
            cur.execute(statement)


def connect(dsn: str):
    conn = psycopg.connect(dsn, autocommit=False, connect_timeout=8)
    conn.row_factory = dict_row
    return conn


def init_node(dsn: str, region: str) -> None:
    with connect(dsn) as conn:
        with conn.cursor() as cur:
            exec_script(cur, NODE_SCHEMA)
            for a in accounts_for(region):
                cur.execute(
                    """
                    INSERT INTO accounts (id, holder, region, city, balance_cents, held_cents, currency, kind, opening_cents)
                    VALUES (%s, %s, %s, %s, %s, 0, %s, %s, %s)
                    ON CONFLICT (id) DO NOTHING
                    """,
                    (a["id"], a["holder"], a["region"], a["city"], a["balance_cents"],
                     a["currency"], a["kind"], a["balance_cents"]),
                )
        conn.commit()


def init_coordinator(dsn: str) -> None:
    with connect(dsn) as conn:
        with conn.cursor() as cur:
            exec_script(cur, COORD_SCHEMA)
            for user in USERS:
                salt = secrets.token_hex(16)
                cur.execute(
                    """
                    INSERT INTO app_users (username, password_hash, salt, full_name, role)
                    VALUES (%s, %s, %s, %s, %s) ON CONFLICT (username) DO NOTHING
                    """,
                    (user["username"], hash_password(user["password"], salt), salt, user["full_name"], user["role"]),
                )
            for cur_code, rate in DEFAULT_RATES.items():
                cur.execute(
                    "INSERT INTO fx_rates (currency, per_usd) VALUES (%s, %s) ON CONFLICT (currency) DO NOTHING",
                    (cur_code, rate),
                )
        conn.commit()


def dump_phases(phases: dict) -> str:
    return json.dumps(phases, ensure_ascii=False, sort_keys=True)


def load_phases(raw: str | None) -> dict:
    if not raw:
        return {}
    return json.loads(raw)

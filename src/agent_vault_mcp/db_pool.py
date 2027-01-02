"""Shared SQLite and PostgreSQL connection management helpers."""

from __future__ import annotations

import logging
import sqlite3
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psycopg
from pgvector.psycopg import register_vector
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

logger = logging.getLogger("agent_vault_mcp.db_pool")

_VECTOR_REGISTERED_CONNS: weakref.WeakSet[Any] = weakref.WeakSet()


def _try_register_vector(conn: psycopg.Connection[Any]) -> bool:
    """Register pgvector adapters on conn once; tolerate a fresh DB before CREATE EXTENSION."""
    if conn in _VECTOR_REGISTERED_CONNS:
        return True
    try:
        register_vector(conn)
        _VECTOR_REGISTERED_CONNS.add(conn)
        return True
    except psycopg.ProgrammingError as exc:
        logger.debug("pgvector type not yet available during connection setup: %s", exc)
        return False


@contextmanager
def sqlite_conn(
    path: str | Path,
    timeout: float = 15.0,
    row_factory: Any = sqlite3.Row,
) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection, commit/rollback, and always close it in finally.

    Sets busy_timeout to match ``timeout`` (never lowering it), enables WAL mode
    and foreign keys.
    """
    db_path = str(path)
    con = sqlite3.connect(db_path, timeout=timeout)
    try:
        if row_factory is not None:
            con.row_factory = row_factory
        busy_ms = max(1000, int(round(float(timeout) * 1000)))
        con.execute(f"PRAGMA busy_timeout={busy_ms}")
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA foreign_keys=ON")
        yield con
        if con.in_transaction:
            con.commit()
    except BaseException:
        if con.in_transaction:
            try:
                con.rollback()
            except sqlite3.Error:
                pass
        raise
    finally:
        con.close()


def create_pg_pool(
    dsn: str,
    *,
    min_size: int = 2,
    max_size: int = 12,
    configure_vector: bool = True,
) -> ConnectionPool[psycopg.Connection[dict[str, Any]]]:
    """Create a shared psycopg ConnectionPool configured with dict_row (and optionally pgvector)."""

    def _configure(conn: psycopg.Connection[dict[str, Any]]) -> None:
        if configure_vector:
            _try_register_vector(conn)

    kwargs: dict[str, Any] = {"row_factory": dict_row}
    pool: ConnectionPool[psycopg.Connection[dict[str, Any]]] = ConnectionPool(
        conninfo=dsn,
        min_size=min_size,
        max_size=max_size,
        kwargs=kwargs,
        configure=_configure if configure_vector else None,
        open=True,
    )
    return pool


@contextmanager
def pg_conn(
    dsn: str,
    pool: ConnectionPool[Any] | None = None,
    *,
    register_pgvector: bool = True,
    autocommit: bool = False,
) -> Iterator[psycopg.Connection[dict[str, Any]]]:
    """Yield a PostgreSQL connection from ``pool`` (or open/close a direct one)."""
    if pool is not None:
        with pool.connection() as con:
            prev_autocommit = con.autocommit
            changed_autocommit = False
            try:
                if prev_autocommit != autocommit:
                    con.autocommit = autocommit
                    changed_autocommit = True
                if register_pgvector and con not in _VECTOR_REGISTERED_CONNS:
                    _try_register_vector(con)
                yield con
                if not autocommit and con.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
                    con.commit()
            except BaseException:
                if not con.autocommit and con.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
                    try:
                        con.rollback()
                    except psycopg.Error:
                        pass
                raise
            finally:
                if changed_autocommit:
                    try:
                        if (
                            not con.autocommit
                            and con.info.transaction_status != psycopg.pq.TransactionStatus.IDLE
                        ):
                            con.rollback()
                        con.autocommit = prev_autocommit
                    except psycopg.Error:
                        pass
        return

    con = psycopg.connect(dsn, row_factory=dict_row, autocommit=autocommit)
    try:
        if register_pgvector:
            _try_register_vector(con)
        yield con
        if not autocommit and con.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
            con.commit()
    except BaseException:
        if not autocommit and con.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
            try:
                con.rollback()
            except psycopg.Error:
                pass
        raise
    finally:
        con.close()


@contextmanager
def pg_repeatable_read_conn(
    dsn: str,
    pool: ConnectionPool[Any] | None = None,
) -> Iterator[psycopg.Connection[dict[str, Any]]]:
    """Yield a PostgreSQL connection inside an explicit REPEATABLE READ READ ONLY transaction.

    Uses ``autocommit=True`` before issuing ``BEGIN TRANSACTION ISOLATION LEVEL
    REPEATABLE READ READ ONLY`` to avoid psycopg 3.3's implicit default-isolation BEGIN.
    """
    with pg_conn(dsn, pool=pool, register_pgvector=True, autocommit=True) as con:
        con.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        try:
            yield con
        finally:
            try:
                if con.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
                    con.execute("ROLLBACK")
            except psycopg.Error:
                pass

#!/usr/bin/env python3
"""Export an existing Wormhole SQLite ledger to an idempotent PostgreSQL SQL script.

Usage:
  python3 scripts/oci/migrate-sqlite-to-pg.py --sqlite /var/lib/wormhole/wormhole.sqlite > migration.sql
  psql "$WORMHOLE_DB_URL" -v ON_ERROR_STOP=1 -f migration.sql
"""

import argparse
import sqlite3


def sql_lit(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def main():
    parser = argparse.ArgumentParser(description="Convert Wormhole SQLite DB to PostgreSQL SQL")
    parser.add_argument("--sqlite", required=True, help="Path to wormhole.sqlite")
    args = parser.parse_args()

    con = sqlite3.connect(f"file:{args.sqlite}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row

    def has_table(name):
        return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None

    def table_cols(name):
        return {r["name"] for r in con.execute(f"PRAGMA table_info({name})").fetchall()}

    print("BEGIN;")

    if has_table("embedders"):
        cols = table_cols("embedders")
        for r in con.execute("SELECT * FROM embedders"):
            vals = [
                sql_lit(r["id"]),
                sql_lit(r["balance"]),
                sql_lit(r["email"] if "email" in cols else ""),
                sql_lit(r["name"] if "name" in cols else ""),
                sql_lit(r["unlimited"] if "unlimited" in cols else 0),
                sql_lit(r["admin"] if "admin" in cols else 0),
                sql_lit(r["secret_hash"] if "secret_hash" in cols else ""),
                sql_lit(r["secret_prefix"] if "secret_prefix" in cols else ""),
            ]
            print(
                f"INSERT INTO embedders (id, balance, email, name, unlimited, admin, secret_hash, secret_prefix) "
                f"VALUES ({', '.join(vals)}) ON CONFLICT (id) DO UPDATE SET "
                f"balance = EXCLUDED.balance, email = EXCLUDED.email, name = EXCLUDED.name, "
                f"unlimited = EXCLUDED.unlimited, admin = EXCLUDED.admin, "
                f"secret_hash = EXCLUDED.secret_hash, secret_prefix = EXCLUDED.secret_prefix;"
            )

    if has_table("admins"):
        for r in con.execute("SELECT entry FROM admins"):
            print(f"INSERT INTO admins (entry) VALUES ({sql_lit(r['entry'])}) ON CONFLICT (entry) DO NOTHING;")

    if has_table("users"):
        for r in con.execute("SELECT id, embedder_id, remaining, consumed FROM users"):
            vals = [sql_lit(r["id"]), sql_lit(r["embedder_id"]), sql_lit(r["remaining"]), sql_lit(r["consumed"])]
            print(
                f"INSERT INTO users (id, embedder_id, remaining, consumed) VALUES ({', '.join(vals)}) "
                f"ON CONFLICT (id) DO UPDATE SET embedder_id = EXCLUDED.embedder_id, "
                f"remaining = EXCLUDED.remaining, consumed = EXCLUDED.consumed;"
            )

    if has_table("sessions"):
        cols = table_cols("sessions")
        for r in con.execute("SELECT * FROM sessions"):
            vals = [
                sql_lit(r["token_hash"]),
                sql_lit(r["embedder_id"]),
                sql_lit(r["user_id"]),
                sql_lit(r["expiry_ns"]),
                sql_lit(r["unrestricted"] if "unrestricted" in cols else 0),
            ]
            print(
                f"INSERT INTO sessions (token_hash, embedder_id, user_id, expiry_ns, unrestricted) "
                f"VALUES ({', '.join(vals)}) ON CONFLICT (token_hash) DO NOTHING;"
            )

    if has_table("dashboard_sessions"):
        for r in con.execute("SELECT token_hash, embedder_id, csrf_token, expiry_ns FROM dashboard_sessions"):
            vals = [sql_lit(r["token_hash"]), sql_lit(r["embedder_id"]), sql_lit(r["csrf_token"]), sql_lit(r["expiry_ns"])]
            print(
                f"INSERT INTO dashboard_sessions (token_hash, embedder_id, csrf_token, expiry_ns) "
                f"VALUES ({', '.join(vals)}) ON CONFLICT (token_hash) DO NOTHING;"
            )

    if has_table("free_demo_quotas"):
        for r in con.execute("SELECT embedder_id, window_start_ns, bytes_used, requests_used FROM free_demo_quotas"):
            vals = [sql_lit(r["embedder_id"]), sql_lit(r["window_start_ns"]), sql_lit(r["bytes_used"]), sql_lit(r["requests_used"])]
            print(
                f"INSERT INTO free_demo_quotas (embedder_id, window_start_ns, bytes_used, requests_used) "
                f"VALUES ({', '.join(vals)}) ON CONFLICT (embedder_id) DO UPDATE SET "
                f"window_start_ns = EXCLUDED.window_start_ns, bytes_used = EXCLUDED.bytes_used, "
                f"requests_used = EXCLUDED.requests_used;"
            )

    if has_table("free_demo_sessions"):
        for r in con.execute("SELECT token_hash, embedder_id, expiry_ns FROM free_demo_sessions"):
            vals = [sql_lit(r["token_hash"]), sql_lit(r["embedder_id"]), sql_lit(r["expiry_ns"])]
            print(
                f"INSERT INTO free_demo_sessions (token_hash, embedder_id, expiry_ns) "
                f"VALUES ({', '.join(vals)}) ON CONFLICT (token_hash) DO NOTHING;"
            )

    print("COMMIT;")
    con.close()


if __name__ == "__main__":
    main()

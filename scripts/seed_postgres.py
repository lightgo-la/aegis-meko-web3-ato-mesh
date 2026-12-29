"""Seed users.json and events.json into PostgreSQL (hello_meko) via batched SQL.

Usage:
  python scripts/seed_postgres.py                   # Generate data/seed.sql and seed local hello-meko-pg container
  python scripts/seed_postgres.py --sql-only        # Only generate data/seed.sql
  python scripts/seed_postgres.py --database-url "$DATABASE_URL"  # Apply db/schema.sql + data/seed.sql via psql
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
SCHEMA_PATH = ROOT / "db" / "schema.sql"
BATCH_SIZE = 250


def sql_str(val: str | None) -> str:
    if val is None:
        return "NULL"
    return "'" + val.replace("'", "''") + "'"


def sql_bool(val: bool) -> str:
    return "TRUE" if val else "FALSE"


def sql_num(val: float | int | None) -> str:
    if val is None:
        return "NULL"
    return str(val)


def build_seed_sql() -> tuple[pathlib.Path, int, int]:
    users = json.loads((DATA_DIR / "users.json").read_text(encoding="utf-8"))
    events = json.loads((DATA_DIR / "events.json").read_text(encoding="utf-8"))

    lines = [
        "BEGIN;",
        "ALTER TABLE agent_decisions ADD COLUMN IF NOT EXISTS postgres_context JSONB NOT NULL DEFAULT '{}'::jsonb;",
        "CREATE TABLE IF NOT EXISTS live_sandbox_meta (meta_key TEXT PRIMARY KEY, meta_val TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());",
        "TRUNCATE TABLE live_sandbox_meta, live_sandbox_events, agent_decisions, benchmark_runs, events, users RESTART IDENTITY CASCADE;",
        "UPDATE live_sandbox_accounts SET account_status = 'NORMAL', updated_at = NOW();",
    ]

    if users:
        user_tuples = [
            "("
            f"{sql_str(u['user_id'])}, {sql_str(u['handle'])}, {sql_str(u['wallet_address'])}, "
            f"{sql_str(u['home_country'])}, {sql_str(u['home_city'])}, {sql_str(u['baseline_device_hash'])}, "
            f"{sql_str(u['baseline_ip_prefix'])}, {u['avg_tx_usd']}, {u['account_balance_usd']}, "
            f"{sql_str(json.dumps(u['whitelisted_addresses']))}::jsonb, {sql_str(u['account_status'])}"
            ")"
            for u in users
        ]
        lines.append(
            "INSERT INTO users (user_id, handle, wallet_address, home_country, home_city, "
            "baseline_device_hash, baseline_ip_prefix, avg_tx_usd, account_balance_usd, "
            "whitelisted_addresses, account_status) VALUES\n  "
            + ",\n  ".join(user_tuples)
            + ";"
        )

    event_header = (
        "INSERT INTO events (event_id, seq_no, event_time, user_id, channel, event_type, "
        "ip_address, geo_country, geo_city, is_tor_vpn, device_hash, user_agent, "
        "wallet_extension, tx_amount_usd, tx_asset, destination_address, contract_action, "
        "support_action, raw_payload, scenario_tag, is_attack_ground_truth, attack_case_id, "
        "attack_step_index, attack_total_steps) VALUES\n  "
    )
    for start in range(0, len(events), BATCH_SIZE):
        chunk = events[start : start + BATCH_SIZE]
        event_tuples = [
            "("
            f"{sql_str(e['event_id'])}, {e['seq_no']}, {sql_str(e['event_time'])}::timestamptz, "
            f"{sql_str(e['user_id'])}, {sql_str(e['channel'])}, {sql_str(e['event_type'])}, "
            f"{sql_str(e['ip_address'])}, {sql_str(e['geo_country'])}, {sql_str(e['geo_city'])}, "
            f"{sql_bool(e['is_tor_vpn'])}, {sql_str(e['device_hash'])}, {sql_str(e['user_agent'])}, "
            f"{sql_str(e['wallet_extension'])}, {sql_num(e['tx_amount_usd'])}, {sql_str(e['tx_asset'])}, "
            f"{sql_str(e['destination_address'])}, {sql_str(e['contract_action'])}, "
            f"{sql_str(e['support_action'])}, {sql_str(json.dumps(e['raw_payload']))}::jsonb, "
            f"{sql_str(e['scenario_tag'])}, {sql_bool(e['is_attack_ground_truth'])}, "
            f"{sql_str(e['attack_case_id'])}, {sql_num(e['attack_step_index'])}, {sql_num(e['attack_total_steps'])}"
            ")"
            for e in chunk
        ]
        lines.append(event_header + ",\n  ".join(event_tuples) + ";")

    lines.append("COMMIT;")
    sql_path = DATA_DIR / "seed.sql"
    sql_path.write_text("\n".join(lines), encoding="utf-8")
    return sql_path, len(users), len(events)


def seed_local_docker(sql_path: pathlib.Path) -> subprocess.CompletedProcess[str]:
    schema_text = SCHEMA_PATH.read_text(encoding="utf-8")
    sql_text = f"{schema_text}\n{sql_path.read_text(encoding='utf-8')}"
    docker_cmd = [
        "docker",
        "exec",
        "-i",
        "hello-meko-pg",
        "psql",
        "-U",
        "postgres",
        "-d",
        "hello_meko",
        "-v",
        "ON_ERROR_STOP=1",
    ]
    if shutil.which("docker"):
        probe = subprocess.run(
            ["docker", "ps", "-q", "-f", "name=^hello-meko-pg$"],
            capture_output=True,
            text=True,
        )
        if probe.returncode == 0 and probe.stdout.strip():
            return subprocess.run(
                docker_cmd,
                input=sql_text,
                capture_output=True,
                text=True,
                check=True,
            )

    if os.name == "nt" and shutil.which("wsl"):
        wsl_cmd = ["wsl", "-d", "Ubuntu", "--", *docker_cmd]
        return subprocess.run(
            wsl_cmd,
            input=sql_text,
            capture_output=True,
            text=True,
            check=True,
        )

    raise RuntimeError(
        "Local Docker container 'hello-meko-pg' is not running. Start it with 'docker compose up -d' or pass --database-url."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate data/seed.sql and optionally seed PostgreSQL.")
    parser.add_argument(
        "--sql-only",
        action="store_true",
        help="Write data/seed.sql without executing against local Docker.",
    )
    parser.add_argument(
        "--database-url",
        default="",
        help="Target Postgres/YugabyteDB connection string to apply db/schema.sql and data/seed.sql via psql.",
    )
    args = parser.parse_args()

    sql_path, n_users, n_events = build_seed_sql()
    print(f"Wrote {sql_path} ({n_users} users, {n_events} events)")

    if args.sql_only:
        return

    db_url = args.database_url.strip() or os.environ.get("SEED_DATABASE_URL", "").strip()
    if db_url:
        subprocess.run(["psql", db_url, "-v", "ON_ERROR_STOP=1", "-f", str(SCHEMA_PATH)], check=True)
        subprocess.run(["psql", db_url, "-v", "ON_ERROR_STOP=1", "-f", str(sql_path)], check=True)
        print("Remote PostgreSQL schema and seed applied.")
        return

    res = seed_local_docker(sql_path)
    print("Postgres seed completed. Tail output:")
    print("\n".join(res.stdout.strip().splitlines()[-5:]))


if __name__ == "__main__":
    main()

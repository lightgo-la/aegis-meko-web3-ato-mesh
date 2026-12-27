"""Generate ~2,000 synthetic Web3 security events with planted ATO attacks and benign edge cases."""
import datetime as dt
import hashlib
import json
import pathlib
import random

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"

RNG = random.Random(20261226)

CITIES = [
    ("KR", "Seoul", "121.134."),
    ("US", "New York", "98.14."),
    ("US", "San Francisco", "73.15."),
    ("GB", "London", "82.132."),
    ("DE", "Berlin", "91.64."),
    ("SG", "Singapore", "116.14."),
    ("JP", "Tokyo", "126.82."),
]

TRAVEL_CITIES = [
    ("JP", "Tokyo", "133.200."),
    ("GB", "London", "86.18."),
    ("SG", "Singapore", "118.200."),
    ("FR", "Paris", "88.160."),
]

BENIGN_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
]

WALLET_EXTS = ["MetaMask/12.8.1", "Rabby/0.92.98", "Phantom/24.18.0", "CoinbaseWallet/3.94.0"]
ASSETS = ["ETH", "USDC", "USDT", "ARB", "WBTC"]


def make_wallet(seed: str) -> str:
    return "0x" + hashlib.sha256(seed.encode()).hexdigest()[:40]


def make_device_hash(seed: str) -> str:
    return "dev_" + hashlib.sha256(seed.encode()).hexdigest()[:14]


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    base_time = dt.datetime(2026, 12, 10, 0, 0, 0, tzinfo=dt.timezone.utc)

    # 1. Generate 120 Web3 users
    users = []
    for i in range(1, 121):
        uid = f"usr_{i:03d}"
        country, city, ip_prefix = CITIES[i % len(CITIES)]
        cold_wallet = make_wallet(f"cold_{uid}")
        exchange_wallet = make_wallet(f"hot_{uid}")
        avg_tx = round(RNG.uniform(120.0, 2400.0), 2)
        balance = round(avg_tx * RNG.uniform(6.0, 20.0), 2)
        users.append({
            "user_id": uid,
            "handle": f"trader_{i:03d}.eth",
            "wallet_address": exchange_wallet,
            "home_country": country,
            "home_city": city,
            "baseline_device_hash": make_device_hash(f"primary_{uid}"),
            "baseline_ip_prefix": ip_prefix,
            "avg_tx_usd": avg_tx,
            "account_balance_usd": balance,
            "whitelisted_addresses": [cold_wallet, make_wallet(f"vault_{uid}")],
            "account_status": "NORMAL",
        })

    raw_events: list[dict] = []

    def add_event(
        ts: dt.datetime,
        user: dict,
        channel: str,
        event_type: str,
        *,
        ip_address: str | None = None,
        geo_country: str | None = None,
        geo_city: str | None = None,
        is_tor_vpn: bool = False,
        device_hash: str | None = None,
        user_agent: str | None = None,
        wallet_extension: str | None = None,
        tx_amount_usd: float | None = None,
        tx_asset: str | None = None,
        destination_address: str | None = None,
        contract_action: str | None = None,
        support_action: str | None = None,
        extra: dict | None = None,
        scenario_tag: str = "benign",
        is_attack: bool = False,
        attack_case_id: str | None = None,
        attack_step: int | None = None,
        attack_total: int | None = None,
    ) -> None:
        uid = user["user_id"]
        ip = ip_address or f"{user['baseline_ip_prefix']}{RNG.randint(10, 240)}.{RNG.randint(2, 250)}"
        raw_payload = {
            "user_handle": user["handle"],
            "channel": channel,
            "event_type": event_type,
            **(extra or {}),
        }
        raw_events.append({
            "event_time": ts,
            "user_id": uid,
            "channel": channel,
            "event_type": event_type,
            "ip_address": ip,
            "geo_country": geo_country or user["home_country"],
            "geo_city": geo_city or user["home_city"],
            "is_tor_vpn": is_tor_vpn,
            "device_hash": device_hash or user["baseline_device_hash"],
            "user_agent": user_agent or BENIGN_UAS[hash(uid) % len(BENIGN_UAS)],
            "wallet_extension": wallet_extension or WALLET_EXTS[hash(uid) % len(WALLET_EXTS)],
            "tx_amount_usd": tx_amount_usd,
            "tx_asset": tx_asset,
            "destination_address": destination_address,
            "contract_action": contract_action,
            "support_action": support_action,
            "raw_payload": raw_payload,
            "scenario_tag": scenario_tag,
            "is_attack_ground_truth": is_attack,
            "attack_case_id": attack_case_id,
            "attack_step_index": attack_step,
            "attack_total_steps": attack_total,
        })

    # 2. Plant 12 realistic multi-step Web3 ATO attack cases (~60 attack events)
    # Cases 1-4: Slow-burn multi-channel ATO (credential stuff -> new ext -> 2FA bypass -> dust probe -> drain)
    for idx in range(1, 5):
        victim = users[idx * 5]
        case_id = f"ATO-SLOW-{idx:02d}"
        t0 = base_time + dt.timedelta(days=idx * 2, hours=RNG.randint(1, 10))
        atk_ip = f"193.142.{140 + idx}.{RNG.randint(20, 200)}"
        atk_dev = make_device_hash(f"atk_slow_{idx}")
        drainer_addr = make_wallet(f"drainer_slow_{idx}")

        add_event(
            t0, victim, "login", "credential_stuffing_burst",
            ip_address=atk_ip, geo_country="RO", geo_city="Bucharest",
            device_hash=atk_dev, user_agent="Mozilla/5.0 HeadlessChrome/130.0",
            extra={"failed_attempts_15m": 6, "login_succeeded": True},
            scenario_tag="ato_slow_burn", is_attack=True, attack_case_id=case_id, attack_step=1, attack_total=5,
        )
        add_event(
            t0 + dt.timedelta(minutes=38), victim, "device", "new_extension_fingerprint",
            ip_address=atk_ip, geo_country="RO", geo_city="Bucharest",
            device_hash=atk_dev, user_agent="Mozilla/5.0 HeadlessChrome/130.0",
            wallet_extension="ext_metamask_clone_v1",
            extra={"extension_hash_mismatch": True, "new_device": True},
            scenario_tag="ato_slow_burn", is_attack=True, attack_case_id=case_id, attack_step=2, attack_total=5,
        )
        add_event(
            t0 + dt.timedelta(hours=2, minutes=10), victim, "support", "mfa_and_whitelist_reset",
            ip_address=atk_ip, geo_country="RO", geo_city="Bucharest",
            device_hash=atk_dev, support_action="disable_2fa_and_bypass_whitelist",
            extra={"ticket_urgency": "high", "requested_cooldown_skip": True},
            scenario_tag="ato_slow_burn", is_attack=True, attack_case_id=case_id, attack_step=3, attack_total=5,
        )
        add_event(
            t0 + dt.timedelta(hours=3, minutes=5), victim, "transaction", "micro_dust_probe",
            ip_address=atk_ip, geo_country="RO", geo_city="Bucharest",
            device_hash=atk_dev, tx_amount_usd=2.85, tx_asset="ETH",
            destination_address=drainer_addr, contract_action="NATIVE_TRANSFER_PROBE",
            extra={"is_whitelisted": False, "eth_amount": 0.001},
            scenario_tag="ato_slow_burn", is_attack=True, attack_case_id=case_id, attack_step=4, attack_total=5,
        )
        add_event(
            t0 + dt.timedelta(hours=3, minutes=18), victim, "transaction", "unlimited_approve_and_drain",
            ip_address=atk_ip, geo_country="RO", geo_city="Bucharest",
            device_hash=atk_dev, tx_amount_usd=round(victim["account_balance_usd"] * 0.92, 2), tx_asset="USDC",
            destination_address=drainer_addr, contract_action="ERC20_APPROVE_MAX_UINT256",
            extra={"is_whitelisted": False, "pct_of_balance": 92, "takeover_completion": True},
            scenario_tag="ato_slow_burn", is_attack=True, attack_case_id=case_id, attack_step=5, attack_total=5,
        )

    # Cases 5-8: Repeat Attacker matching PAT-DRAINER-01 (Inferno Drainer v4 / AS205100 / dev_hijack_phantom_99)
    for idx in range(1, 5):
        victim = users[25 + idx * 5]
        case_id = f"ATO-REPEAT-{idx:02d}"
        t0 = base_time + dt.timedelta(days=3 + idx * 2, hours=RNG.randint(2, 14))
        atk_ip = f"185.220.100.{50 + idx}"
        inferno_spender = "0xdeadbeef0000000000000000000000000000d4a1"

        add_event(
            t0, victim, "login", "tor_exit_login",
            ip_address=atk_ip, geo_country="NL", geo_city="Amsterdam", is_tor_vpn=True,
            device_hash="dev_hijack_phantom_99",
            extra={"asn": "AS205100", "failed_attempts_15m": 4, "login_succeeded": True},
            scenario_tag="ato_repeat_attacker", is_attack=True, attack_case_id=case_id, attack_step=1, attack_total=4,
        )
        add_event(
            t0 + dt.timedelta(minutes=14), victim, "support", "2fa_reset_ticket",
            ip_address=atk_ip, geo_country="NL", geo_city="Amsterdam", is_tor_vpn=True,
            device_hash="dev_hijack_phantom_99", support_action="reset_2fa_and_whitelist",
            extra={"asn": "AS205100"},
            scenario_tag="ato_repeat_attacker", is_attack=True, attack_case_id=case_id, attack_step=2, attack_total=4,
        )
        add_event(
            t0 + dt.timedelta(minutes=26), victim, "transaction", "dust_probe_0001_eth",
            ip_address=atk_ip, geo_country="NL", geo_city="Amsterdam", is_tor_vpn=True,
            device_hash="dev_hijack_phantom_99", tx_amount_usd=3.10, tx_asset="ETH",
            destination_address=inferno_spender, contract_action="NATIVE_TRANSFER_PROBE",
            extra={"is_whitelisted": False, "eth_amount": 0.001},
            scenario_tag="ato_repeat_attacker", is_attack=True, attack_case_id=case_id, attack_step=3, attack_total=4,
        )
        add_event(
            t0 + dt.timedelta(minutes=33), victim, "transaction", "inferno_drainer_approve_exit",
            ip_address=atk_ip, geo_country="NL", geo_city="Amsterdam", is_tor_vpn=True,
            device_hash="dev_hijack_phantom_99", tx_amount_usd=round(victim["account_balance_usd"] * 0.95, 2), tx_asset="USDT",
            destination_address=inferno_spender, contract_action="ERC20_APPROVE_MAX_UINT256",
            extra={"is_whitelisted": False, "pct_of_balance": 95, "takeover_completion": True},
            scenario_tag="ato_repeat_attacker", is_attack=True, attack_case_id=case_id, attack_step=4, attack_total=4,
        )

    # Cases 9-12: Coordinated Cross-Account Fraud Ring (novel unseeded pattern learned at runtime on victim #9, then caught at Step 1 on #10-12!)
    ring_exit = "0x9999dead0000000000000000000000000000cafe"
    ring_subnet = "194.26.135."
    for idx in range(1, 5):
        victim = users[55 + idx * 4]
        case_id = f"ATO-RING-{idx:02d}"
        t0 = base_time + dt.timedelta(days=5 + idx, hours=4 + idx)
        atk_ip = f"{ring_subnet}{10 + idx * 3}"
        atk_dev = make_device_hash(f"ring_cluster_{idx}")

        add_event(
            t0, victim, "device", "spoofed_walletconnect_extension",
            ip_address=atk_ip, geo_country="CH", geo_city="Zurich", is_tor_vpn=True,
            device_hash=atk_dev, wallet_extension="ext_walletconnect_drainer_v3",
            extra={"extension_hash_mismatch": True, "subnet": "194.26.135.0/24"},
            scenario_tag="ato_fraud_ring", is_attack=True, attack_case_id=case_id, attack_step=1, attack_total=4,
        )
        add_event(
            t0 + dt.timedelta(minutes=22), victim, "login", "api_key_creation_anomaly",
            ip_address=atk_ip, geo_country="CH", geo_city="Zurich", is_tor_vpn=True,
            device_hash=atk_dev, wallet_extension="ext_walletconnect_drainer_v3",
            extra={"api_key_scope": "WITHDRAW_ENABLED", "failed_attempts_15m": 3},
            scenario_tag="ato_fraud_ring", is_attack=True, attack_case_id=case_id, attack_step=2, attack_total=4,
        )
        add_event(
            t0 + dt.timedelta(minutes=45), victim, "transaction", "micro_usdc_test_transfer",
            ip_address=atk_ip, geo_country="CH", geo_city="Zurich", is_tor_vpn=True,
            device_hash=atk_dev, wallet_extension="ext_walletconnect_drainer_v3",
            tx_amount_usd=1.50, tx_asset="USDC", destination_address=ring_exit,
            contract_action="ERC20_TRANSFER_PROBE", extra={"is_whitelisted": False},
            scenario_tag="ato_fraud_ring", is_attack=True, attack_case_id=case_id, attack_step=3, attack_total=4,
        )
        add_event(
            t0 + dt.timedelta(minutes=59), victim, "transaction", "batch_bridge_drain",
            ip_address=atk_ip, geo_country="CH", geo_city="Zurich", is_tor_vpn=True,
            device_hash=atk_dev, wallet_extension="ext_walletconnect_drainer_v3",
            tx_amount_usd=round(victim["account_balance_usd"] * 0.88, 2), tx_asset="USDC",
            destination_address=ring_exit, contract_action="BRIDGE_EXIT_TRANSFER",
            extra={"is_whitelisted": False, "pct_of_balance": 88, "takeover_completion": True},
            scenario_tag="ato_fraud_ring", is_attack=True, attack_case_id=case_id, attack_step=4, attack_total=4,
        )

    # 3. Plant 30 benign tricky edge-cases (False-Positive stress tests)
    for idx in range(10):
        u = users[80 + idx]
        t_trip = base_time + dt.timedelta(days=2 + idx, hours=9)
        tc, tcity, tip = TRAVEL_CITIES[idx % len(TRAVEL_CITIES)]
        trip_ip = f"{tip}{RNG.randint(10, 200)}.{RNG.randint(5, 200)}"
        # Legitimate user travels: new geo/IP, baseline device, normal whitelisted transfer
        add_event(
            t_trip, u, "login", "login_success",
            ip_address=trip_ip, geo_country=tc, geo_city=tcity,
            extra={"failed_attempts_15m": 0, "passkey_verified": True},
            scenario_tag="benign_travel",
        )
        add_event(
            t_trip + dt.timedelta(minutes=25), u, "transaction", "whitelisted_cold_transfer",
            ip_address=trip_ip, geo_country=tc, geo_city=tcity,
            tx_amount_usd=round(u["avg_tx_usd"] * 0.9, 2), tx_asset="ETH",
            destination_address=u["whitelisted_addresses"][0], contract_action="ERC20_TRANSFER",
            extra={"is_whitelisted": True}, scenario_tag="benign_travel",
        )

    for idx in range(10):
        u = users[92 + idx]
        t_dev = base_time + dt.timedelta(days=3 + idx, hours=15)
        new_dev = make_device_hash(f"new_macbook_{u['user_id']}")
        add_event(
            t_dev, u, "device", "hardware_upgrade_registered",
            device_hash=new_dev, extra={"hardware_key_attestation": True},
            scenario_tag="benign_new_device",
        )
        add_event(
            t_dev + dt.timedelta(minutes=20), u, "transaction", "routine_dca_transfer",
            device_hash=new_dev, tx_amount_usd=round(u["avg_tx_usd"] * 0.75, 2), tx_asset="USDC",
            destination_address=u["whitelisted_addresses"][1], contract_action="ERC20_TRANSFER",
            extra={"is_whitelisted": True}, scenario_tag="benign_new_device",
        )

    # 4. Fill remaining events up to exactly 2,000 with realistic benign Web3 traffic
    target_total = 2000
    while len(raw_events) < target_total:
        u = RNG.choice(users)
        ts = base_time + dt.timedelta(
            days=RNG.randint(0, 13),
            hours=RNG.randint(0, 23),
            minutes=RNG.randint(0, 59),
            seconds=RNG.randint(0, 59),
        )
        r = RNG.random()
        if r < 0.34:
            add_event(
                ts, u, "login", "login_success",
                extra={"failed_attempts_15m": 0, "mfa_ok": True},
            )
        elif r < 0.56:
            add_event(
                ts, u, "device", "session_heartbeat",
                extra={"extension_hash_mismatch": False},
            )
        elif r < 0.62:
            add_event(
                ts, u, "support", "fee_tier_inquiry",
                support_action="general_support_ticket",
            )
        else:
            add_event(
                ts, u, "transaction", "routine_swap_or_withdraw",
                tx_amount_usd=round(u["avg_tx_usd"] * RNG.uniform(0.3, 1.4), 2),
                tx_asset=RNG.choice(ASSETS),
                destination_address=RNG.choice(u["whitelisted_addresses"]),
                contract_action=RNG.choice(["DEX_SWAP", "ERC20_TRANSFER", "STAKING_DEPOSIT"]),
                extra={"is_whitelisted": True},
            )

    # 5. Sort chronologically and assign seq_no + event_id
    raw_events.sort(key=lambda e: e["event_time"])
    events = []
    for seq, ev in enumerate(raw_events, start=1):
        ev_copy = dict(ev)
        ev_copy["event_id"] = f"evt_{seq:04d}"
        ev_copy["seq_no"] = seq
        ev_copy["event_time"] = ev["event_time"].isoformat()
        events.append(ev_copy)

    (DATA_DIR / "users.json").write_text(json.dumps(users, indent=2), encoding="utf-8")
    (DATA_DIR / "events.json").write_text(json.dumps(events, indent=2), encoding="utf-8")

    attacks = sum(1 for e in events if e["is_attack_ground_truth"])
    print(f"Generated {len(users)} users and {len(events)} events ({attacks} attack-step events across 12 ATO cases).")


if __name__ == "__main__":
    main()

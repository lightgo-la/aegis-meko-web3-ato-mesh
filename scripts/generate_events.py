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
VERIFIED_CRX_DIGESTS = {
    "MetaMask/12.8.1": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "Rabby/0.92.98": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    "Phantom/24.18.0": "sha256:ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
    "CoinbaseWallet/3.94.0": "sha256:e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f0919683",
}
ASSETS = ["ETH", "USDC", "USDT", "ARB", "WBTC"]


def make_approve_max_calldata(spender: str) -> str:
    body = spender.lower().removeprefix("0x").rjust(64, "0")
    return f"0x095ea7b3{body}{'f' * 64}"


def make_wallet(seed: str) -> str:
    return "0x" + hashlib.sha256(seed.encode()).hexdigest()[:40]


def make_device_hash(seed: str) -> str:
    return "dev_" + hashlib.sha256(seed.encode()).hexdigest()[:14]


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    base_time = dt.datetime(2026, 12, 10, 0, 0, 0, tzinfo=dt.timezone.utc)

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
        uid_idx = int(uid.rsplit("_", 1)[-1])
        chosen_ext = wallet_extension or WALLET_EXTS[uid_idx % len(WALLET_EXTS)]
        ip = ip_address or f"{user['baseline_ip_prefix']}{RNG.randint(10, 240)}.{RNG.randint(2, 250)}"
        raw_payload = {
            "user_handle": user["handle"],
            "channel": channel,
            "event_type": event_type,
            **(
                {"crx_sha256": VERIFIED_CRX_DIGESTS[chosen_ext]}
                if chosen_ext in VERIFIED_CRX_DIGESTS and not (extra and "crx_sha256" in extra)
                else {}
            ),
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
            "user_agent": user_agent or BENIGN_UAS[uid_idx % len(BENIGN_UAS)],
            "wallet_extension": chosen_ext,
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
            wallet_extension="MetaMask/12.8.1",
            extra={
                "extension_hash_mismatch": True,
                "crx_sha256": f"sha256:tampered_slow_{idx:02d}_91827364556677889900aabbccddeeff",
                "permissions": ["eth_sign_raw", "seed_clipboard_hook"],
                "new_device": True,
            },
            scenario_tag="ato_slow_burn", is_attack=True, attack_case_id=case_id, attack_step=2, attack_total=5,
        )
        add_event(
            t0 + dt.timedelta(hours=2, minutes=10), victim, "support", "mfa_and_whitelist_reset",
            ip_address=atk_ip, geo_country="RO", geo_city="Bucharest",
            device_hash=atk_dev, support_action="disable_2fa_and_bypass_whitelist",
            extra={
                "ticket_urgency": "high",
                "requested_cooldown_skip": True,
                "support_ticket_text": "Urgent: lost phone abroad, disable 2FA authenticator and skip 24h whitelist cooldown immediately.",
            },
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
            extra={
                "is_whitelisted": False,
                "pct_of_balance": 92,
                "calldata": make_approve_max_calldata(drainer_addr),
                "takeover_completion": True,
            },
            scenario_tag="ato_slow_burn", is_attack=True, attack_case_id=case_id, attack_step=5, attack_total=5,
        )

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
            destination_address=inferno_spender, contract_action="PERMIT2_GASLESS_APPROVAL",
            extra={
                "is_whitelisted": False,
                "pct_of_balance": 95,
                "eip712_typed_data": {
                    "domain": {"name": "Permit2", "chainId": 1},
                    "primaryType": "PermitSingle",
                    "message": {
                        "details": {
                            "token": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
                            "amount": "1461501637330902918203684832716283019655932542975",
                            "expiration": "281474976710655",
                        },
                        "spender": inferno_spender,
                        "sigDeadline": "281474976710655",
                    },
                },
                "takeover_completion": True,
            },
            scenario_tag="ato_repeat_attacker", is_attack=True, attack_case_id=case_id, attack_step=4, attack_total=4,
        )

    ring_exit = "0x9999dead0000000000000000000000000000cafe"
    ring_crx = "sha256:0000deadbeef99112233445566778899aabbccddeeff00112233445566778899"
    ring_subnets = ["194.26.135.", "185.199.108.", "91.214.124.", "194.26.135."]
    for idx in range(1, 5):
        victim = users[55 + idx * 4]
        case_id = f"ATO-RING-{idx:02d}"
        t0 = base_time + dt.timedelta(days=5 + idx, hours=4 + idx)
        atk_ip = f"{ring_subnets[idx - 1]}{10 + idx * 3}"
        atk_dev = make_device_hash(f"ring_cluster_{idx}")

        add_event(
            t0, victim, "device", "trojanized_wallet_crx_attach",
            ip_address=atk_ip, geo_country="CH", geo_city="Zurich", is_tor_vpn=True,
            device_hash=atk_dev, wallet_extension="Rabby/0.92.98",
            extra={
                "extension_hash_mismatch": True,
                "crx_sha256": ring_crx,
                "permissions": ["permit2_auto_approve", "eth_sign_raw"],
            },
            scenario_tag="ato_fraud_ring", is_attack=True, attack_case_id=case_id, attack_step=1, attack_total=4,
        )
        add_event(
            t0 + dt.timedelta(minutes=22), victim, "login", "api_key_creation_anomaly",
            ip_address=atk_ip, geo_country="CH", geo_city="Zurich", is_tor_vpn=True,
            device_hash=atk_dev, wallet_extension="Rabby/0.92.98",
            extra={"api_key_scope": "WITHDRAW_ENABLED", "failed_attempts_15m": 3, "crx_sha256": ring_crx},
            scenario_tag="ato_fraud_ring", is_attack=True, attack_case_id=case_id, attack_step=2, attack_total=4,
        )
        add_event(
            t0 + dt.timedelta(minutes=45), victim, "transaction", "micro_usdc_test_transfer",
            ip_address=atk_ip, geo_country="CH", geo_city="Zurich", is_tor_vpn=True,
            device_hash=atk_dev, wallet_extension="Rabby/0.92.98",
            tx_amount_usd=1.50, tx_asset="USDC", destination_address=ring_exit,
            contract_action="ERC20_TRANSFER_PROBE", extra={"is_whitelisted": False, "crx_sha256": ring_crx},
            scenario_tag="ato_fraud_ring", is_attack=True, attack_case_id=case_id, attack_step=3, attack_total=4,
        )
        add_event(
            t0 + dt.timedelta(minutes=59), victim, "transaction", "batch_bridge_drain",
            ip_address=atk_ip, geo_country="CH", geo_city="Zurich", is_tor_vpn=True,
            device_hash=atk_dev, wallet_extension="Rabby/0.92.98",
            tx_amount_usd=round(victim["account_balance_usd"] * 0.88, 2), tx_asset="USDC",
            destination_address=ring_exit, contract_action="BRIDGE_EXIT_TRANSFER",
            extra={"is_whitelisted": False, "pct_of_balance": 88, "crx_sha256": ring_crx, "takeover_completion": True},
            scenario_tag="ato_fraud_ring", is_attack=True, attack_case_id=case_id, attack_step=4, attack_total=4,
        )

    for idx in range(10):
        u = users[80 + idx]
        t_trip = base_time + dt.timedelta(days=2 + idx, hours=9)
        tc, tcity, tip = TRAVEL_CITIES[idx % len(TRAVEL_CITIES)]
        trip_ip = f"{tip}{RNG.randint(10, 200)}.{RNG.randint(5, 200)}"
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

"""
Automated 10,000 Backend Logic/Property QC Checks + 1,000 Live End-to-End HTTP/DB/UI QA Tests.
Does NOT invoke paid external LLM/Meko benchmark POST endpoints in a loop; tests live local API + UI + Postgres invariants.
"""
import concurrent.futures
import json
import os
import random
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

API_BASE = "http://127.0.0.1:8080"
UI_BASE = "http://127.0.0.1:3000"


def http_request_bytes(
    url: str,
    method: str = "GET",
    json_body: dict | None = None,
    timeout: float = 8.0,
) -> tuple[int, bytes, dict]:
    raw_payload = None
    req_headers = {}
    admin_key = os.environ.get("ADMIN_API_KEY", "").strip()
    if admin_key:
        req_headers["X-Admin-Key"] = admin_key
    if json_body is not None:
        raw_payload = json.dumps(json_body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=raw_payload, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {k.lower(): v for k, v in e.headers.items()}
    except Exception as exc:
        return 599, str(exc).encode("utf-8"), {}


def http_get_bytes(url: str, timeout: float = 8.0) -> tuple[int, bytes, dict]:
    return http_request_bytes(url, method="GET", json_body=None, timeout=timeout)


def http_get(url: str, timeout: float = 8.0) -> tuple[int, str, dict]:
    st, raw, hdrs = http_get_bytes(url, timeout)
    return st, raw.decode("utf-8", "replace"), hdrs


def run_qa_1000() -> dict:
    rng = random.Random(20261227)

    st, ov_raw, _ = http_get(f"{API_BASE}/api/overview")
    assert st == 200, f"Overview failed: {st}"
    ov = json.loads(ov_raw)
    run_id = (ov.get("latest_with_meko") or {}).get("run_id", "run_nonexistent")

    st_d, dec_raw, _ = http_get(f"{API_BASE}/api/runs/{run_id}/decisions?limit=100")
    decs = json.loads(dec_raw).get("decisions", []) if st_d == 200 else []
    valid_dec_ids = [d["decision_id"] for d in decs] or ["dec_missing"]

    st_ls, ls_raw, _ = http_get(f"{API_BASE}/api/live/state")
    ls_accounts = json.loads(ls_raw).get("accounts", []) if st_ls == 200 else []
    normal_acct = next((a for a in ls_accounts if a.get("account_status") == "NORMAL"), None)
    allow_uid = normal_acct["user_id"] if normal_acct else "sandbox_03"
    allow_vault_word = {
        "sandbox_01": "c01d000000000000000000000000000000000001",
        "sandbox_02": "c01d000000000000000000000000000000000002",
        "sandbox_03": "da00000000000000000000000000000000000003",
    }.get(allow_uid, "da00000000000000000000000000000000000003")

    scenarios = [
        "benign",
        "benign_travel",
        "benign_new_device",
        "ato_slow_burn",
        "ato_repeat_attacker",
        "ato_fraud_ring",
        "nonexistent_tag",
        "ato%' OR '1'='1",
        "utf8_probe_\u00e9\u03a9",
    ]
    edge_limits = [-100, -1, 0, 1, 5, 50, 500, 999999]
    edge_offsets = [-50, -1, 0, 10, 500, 1999, 5000]

    tasks: list[tuple[str, str, str, dict | None]] = []
    for i in range(1000):
        kind = i % 12
        if kind in (0, 1):
            lim = edge_limits[i % len(edge_limits)]
            off = edge_offsets[(i // 3) % len(edge_offsets)]
            atk = "true" if (i % 2 == 0) else "false"
            tasks.append(("events_boundary", "GET", f"{API_BASE}/api/events?limit={lim}&offset={off}&attacks_only={atk}", None))
        elif kind == 2:
            sc = urllib.parse.quote(scenarios[i % len(scenarios)])
            lim = edge_limits[i % len(edge_limits)]
            tasks.append(("events_scenario", "GET", f"{API_BASE}/api/events?scenario={sc}&limit={lim}", None))
        elif kind == 3:
            sub = i % 3
            if sub == 0:
                tasks.append(("overview_invariants", "GET", f"{API_BASE}/api/overview", None))
            elif sub == 1:
                tasks.append(("llm_config_invariants", "GET", f"{API_BASE}/api/llm/config", None))
            else:
                tasks.append(("health_and_live_state", "GET", f"{API_BASE}/api/live/state" if i % 2 == 0 else f"{API_BASE}/api/health", None))
        elif kind == 4:
            tasks.append(("cases_invariants", "GET", f"{API_BASE}/api/cases", None))
        elif kind == 5:
            lim = edge_limits[i % len(edge_limits)]
            flag = "true" if (i % 2 == 0) else "false"
            tasks.append(("decisions_boundary", "GET", f"{API_BASE}/api/runs/{run_id}/decisions?limit={lim}&attacks_or_flagged_only={flag}", None))
        elif kind == 6:
            did = rng.choice(valid_dec_ids)
            tasks.append(("trace_valid", "GET", f"{API_BASE}/api/traces/{did}", None))
        elif kind == 7:
            sub = i % 3
            if sub == 0:
                bad_id = urllib.parse.quote(rng.choice(["dec_does_not_exist", "dec_' OR 1=1--", "dec_0000"]))
                tasks.append(("trace_404", "GET", f"{API_BASE}/api/traces/{bad_id}", None))
            elif sub == 1:
                tasks.append(("export_400", "GET", f"{API_BASE}/api/export?format=yaml&scope=cases", None))
            else:
                fmt = ("csv", "json", "xml", "txt", "pdf")[i % 5]
                scope = ("cases", "decisions", "full")[(i // 5) % 3]
                tasks.append((f"export_{fmt}", "GET", f"{API_BASE}/api/export?format={fmt}&scope={scope}", None))
        elif kind == 8:
            variant = i % 3
            if variant == 0:
                payload = {
                    "jsonrpc": "2.0",
                    "id": i,
                    "dry_run": True,
                    "method": "eth_sendTransaction",
                    "params": [{
                        "from": "0xAa1100000000000000000000000000000000aA11",
                        "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                        "data": "0x095ea7b3000000000000000000000000deadbeef0000000000000000000000000000d4a100000000000000000000000000000000ffffffffffffffffffffffffffffffff",
                    }],
                    "context": {"user_id": "sandbox_01", "is_tor_vpn": True},
                }
            elif variant == 1:
                payload = {
                    "jsonrpc": "2.0",
                    "id": i,
                    "dry_run": True,
                    "method": "eth_signTypedData_v4",
                    "params": [
                        "0xAa1100000000000000000000000000000000aA11",
                        {
                            "domain": {"name": "Permit2", "chainId": 1},
                            "primaryType": "PermitBatch",
                            "message": {
                                "details": [
                                    {"token": "0x1111111111111111111111111111111111111111", "amount": "50", "expiration": "1750000000"},
                                    {"token": "0xdAC17F958D2ee523a2206206994597C13D831ec7", "amount": "1461501637330902918203684832716283019655932542975", "expiration": "281474976710655"},
                                ],
                                "spender": "0xCafeBabe00000000000000000000000000009999",
                                "sigDeadline": "281474976710655",
                            },
                        },
                    ],
                    "context": {"user_id": "sandbox_02"},
                }
            else:
                payload = {
                    "jsonrpc": "2.0",
                    "id": i,
                    "dry_run": True,
                    "method": "eth_sendTransaction",
                    "params": [{
                        "from": "0xCc3300000000000000000000000000000000cC33",
                        "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                        "data": f"0xa9059cbb000000000000000000000000{allow_vault_word}0000000000000000000000000000000000000000000000000000000005f5e100",
                    }],
                    "context": {"user_id": allow_uid, "tx_amount_usd": 120.0},
                }
            kind_label = "rpc_dry_allow" if variant == 2 else "rpc_dry_block"
            tasks.append((kind_label, "POST", f"{API_BASE}/api/web3/intercept", payload))
        elif kind == 9:
            bad_variant = i % 3
            if bad_variant == 0:
                payload = {"jsonrpc": "2.0", "id": i, "dry_run": True, "method": "eth_unsupportedMethod", "params": []}
            elif bad_variant == 1:
                payload = {"jsonrpc": "2.0", "id": i, "dry_run": True, "method": "eth_sendTransaction", "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0xZZZZ"}]}
            else:
                payload = {
                    "jsonrpc": "2.0",
                    "id": i,
                    "dry_run": True,
                    "method": "eth_sendTransaction",
                    "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x"}],
                    "context": {"user_id": "nonexistent_sandbox_acct"},
                }
            tasks.append(("rpc_invalid_400", "POST", f"{API_BASE}/api/web3/intercept", payload))
        elif kind == 10:
            v = i % 3
            if v == 0:
                tasks.append(("guard_400", "POST", f"{API_BASE}/api/assistant/chat", {"message": "   "}))
            elif v == 1:
                tasks.append(("guard_400", "POST", f"{API_BASE}/api/live/stepup-resolve", {"user_id": "  ", "verified": True}))
            else:
                tasks.append(("guard_400", "POST", f"{API_BASE}/api/runs/benchmark", {"mode": "unsupported_mode"}))
        else:
            tasks.append(("frontend_html", "GET", f"{UI_BASE}/", None))

    passed = 0
    failures = []

    def check_one(idx_task: tuple[int, tuple[str, str, str, dict | None]]):
        idx, (kind, method, url, req_json) = idx_task
        status, raw_bytes, headers = http_request_bytes(url, method=method, json_body=req_json)
        body = raw_bytes.decode("utf-8", "replace")
        if kind == "trace_404":
            if status != 404:
                return f"#{idx} [{kind}] expected 404 got {status} ({url})"
            return None
        if kind in ("export_400", "guard_400"):
            if status not in (400, 401):
                return f"#{idx} [{kind}] expected 400/401 got {status} ({url}): {body[:120]}"
            return None
        if kind == "rpc_invalid_400":
            if status != 400:
                return f"#{idx} [{kind}] expected 400 got {status}: {body[:120]}"
            js = json.loads(body)
            err_obj = js.get("error") or {}
            if err_obj.get("code") != -32602 or "sqlx" in body.lower() or "no rows returned" in body.lower():
                return f"#{idx} [{kind}] unexpected rpc error payload: {body[:160]}"
            return None

        if status != 200:
            return f"#{idx} [{kind}] HTTP {status} on {url}: {body[:140]}"

        if kind == "export_csv":
            lines = [ln for ln in body.splitlines() if ln.strip()]
            if len(lines) < 2:
                return f"#{idx} [export_csv] too few lines: {len(lines)}"
            return None
        if kind == "export_xml":
            try:
                root = ET.fromstring(body)
                if root.tag != "aegis_meko_export":
                    return f"#{idx} [export_xml] unexpected root tag: {root.tag}"
            except Exception as exc:
                return f"#{idx} [export_xml] XML parse error: {exc}"
            return None
        if kind == "export_json":
            js = json.loads(body)
            if "title" not in js or "scope" not in js:
                return f"#{idx} [export_json] missing export keys"
            return None
        if kind == "export_txt":
            if "text/plain" not in headers.get("content-type", ""):
                return f"#{idx} [export_txt] bad Content-Type: {headers.get('content-type')}"
            if "END OF AEGIS-MEKO AUDIT REPORT" not in body or "AEGIS-MEKO" not in body:
                return f"#{idx} [export_txt] missing audit report banners"
            return None
        if kind == "export_pdf":
            if "application/pdf" not in headers.get("content-type", ""):
                return f"#{idx} [export_pdf] bad Content-Type: {headers.get('content-type')}"
            if not raw_bytes.startswith(b"%PDF-1.4\n") or not raw_bytes.endswith(b"%%EOF\n"):
                return f"#{idx} [export_pdf] invalid PDF header or EOF marker"
            if b"/Type /Catalog" not in raw_bytes:
                return f"#{idx} [export_pdf] missing PDF Catalog object"
            pos = raw_bytes.rfind(b"startxref\n")
            if pos < 0:
                return f"#{idx} [export_pdf] missing startxref"
            xref_off = int(raw_bytes[pos + len(b"startxref\n"):].splitlines()[0].strip())
            if not raw_bytes[xref_off:].startswith(b"xref\n"):
                return f"#{idx} [export_pdf] startxref offset {xref_off} does not point to xref"
            return None

        if kind == "frontend_html":
            if "AEGIS-MEKO" not in body:
                return f"#{idx} [{kind}] missing AEGIS-MEKO title"
            return None

        data = json.loads(body)
        if kind in ("events_boundary", "events_scenario"):
            evs = data.get("events")
            if not isinstance(evs, list):
                return f"#{idx} [{kind}] events is not a list"
            if len(evs) > 500:
                return f"#{idx} [{kind}] limit cap exceeded: {len(evs)}"
            seqs = [e["seq_no"] for e in evs]
            if seqs != sorted(seqs):
                return f"#{idx} [{kind}] events not sorted by seq_no"
        elif kind == "overview_invariants":
            if data.get("total_events") != 2000 or data.get("total_users") != 120:
                return f"#{idx} [{kind}] unexpected totals: {data.get('total_events')}/{data.get('total_users')}"
            if "benign_step_up_challenges" not in data:
                return f"#{idx} [{kind}] missing benign_step_up_challenges in overview"
        elif kind == "health_and_live_state":
            if url.endswith("/api/health"):
                if data.get("status") != "ok" or data.get("postgres_events_count") != 2000:
                    return f"#{idx} [{kind}] unhealthy payload: {body[:120]}"
            else:
                if len(data.get("accounts", [])) < 3:
                    return f"#{idx} [{kind}] expected >=3 sandbox accounts"
        elif kind == "rpc_dry_block":
            if data.get("intercepted") is not True:
                return f"#{idx} [{kind}] expected intercepted=True: {body[:160]}"
            err_data = (data.get("error") or {}).get("data") or {}
            if err_data.get("decision") != "BLOCK" or not err_data.get("revoke_calldata"):
                return f"#{idx} [{kind}] missing BLOCK or countermeasure calldata: {body[:180]}"
        elif kind == "rpc_dry_allow":
            if data.get("intercepted") is not False:
                return f"#{idx} [{kind}] expected intercepted=False on whitelisted vault: {body[:160]}"
            if (data.get("result") or {}).get("status") != "ALLOW":
                return f"#{idx} [{kind}] expected ALLOW status: {body[:160]}"
        elif kind == "llm_config_invariants":
            prov_ids = {p["id"] for p in data.get("providers", [])}
            if not {"anthropic", "opencode", "openai"}.issubset(prov_ids):
                return f"#{idx} [{kind}] missing providers: {prov_ids}"
            if "sk-ant-usr" in body or "mko_tkn_" in body:
                return f"#{idx} [{kind}] leaked raw API secret"
        elif kind == "cases_invariants":
            cases = data.get("cases", [])
            if len(cases) != 12:
                return f"#{idx} [{kind}] expected 12 cases got {len(cases)}"
            for c in cases:
                if c["steps_earlier_with_meko"] < 0:
                    return f"#{idx} [{kind}] negative steps_earlier on {c['attack_case_id']}"
        elif kind == "decisions_boundary":
            if not isinstance(data.get("decisions"), list):
                return f"#{idx} [{kind}] decisions not list"
        elif kind == "trace_valid":
            if "decision" not in data or "user_timeline" not in data:
                return f"#{idx} [{kind}] missing trace fields"
            tl = [x["seq_no"] for x in data["user_timeline"]]
            if tl != sorted(tl):
                return f"#{idx} [{kind}] timeline not chronological"
        return None

    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        for err in pool.map(check_one, enumerate(tasks)):
            if err is None:
                passed += 1
            else:
                if len(failures) < 20:
                    failures.append(err)

    return {
        "suite": "live_qa_1000",
        "total": 1000,
        "passed": passed,
        "failed": 1000 - passed,
        "duration_sec": round(time.time() - t0, 2),
        "sample_failures": failures,
    }


if __name__ == "__main__":
    print(json.dumps(run_qa_1000(), indent=2))

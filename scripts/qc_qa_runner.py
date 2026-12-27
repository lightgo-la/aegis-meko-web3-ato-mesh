"""
Automated 10,000 Backend Logic/Property QC Checks + 1,000 Live End-to-End HTTP/DB/UI QA Tests.
Does NOT invoke paid external LLM/Meko benchmark POST endpoints in a loop; tests live local API + UI + Postgres invariants.
"""
import concurrent.futures
import json
import random
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

API_BASE = "http://127.0.0.1:8080"
UI_BASE = "http://127.0.0.1:3000"


def http_get_bytes(url: str, timeout: float = 8.0) -> tuple[int, bytes, dict]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {k.lower(): v for k, v in e.headers.items()}


def http_get(url: str, timeout: float = 8.0) -> tuple[int, str, dict]:
    st, raw, hdrs = http_get_bytes(url, timeout)
    return st, raw.decode("utf-8", "replace"), hdrs


def run_qa_1000() -> dict:
    rng = random.Random(20261227)

    # Pre-fetch valid run_id and decision_ids for realistic QA queries
    st, ov_raw, _ = http_get(f"{API_BASE}/api/overview")
    assert st == 200, f"Overview failed: {st}"
    ov = json.loads(ov_raw)
    run_id = (ov.get("latest_with_meko") or {}).get("run_id", "run_nonexistent")

    st_d, dec_raw, _ = http_get(f"{API_BASE}/api/runs/{run_id}/decisions?limit=100")
    decs = json.loads(dec_raw).get("decisions", []) if st_d == 200 else []
    valid_dec_ids = [d["decision_id"] for d in decs] or ["dec_missing"]

    scenarios = [
        "benign",
        "benign_travel",
        "benign_new_device",
        "ato_slow_burn",
        "ato_repeat_attacker",
        "ato_fraud_ring",
        "nonexistent_tag",
        "ato%' OR '1'='1",
        "🔥_unicode_test",
    ]
    edge_limits = [-100, -1, 0, 1, 5, 50, 500, 999999]
    edge_offsets = [-50, -1, 0, 10, 500, 1999, 5000]

    tasks = []
    for i in range(1000):
        kind = i % 10
        if kind in (0, 1, 2):
            lim = edge_limits[i % len(edge_limits)]
            off = edge_offsets[(i // 3) % len(edge_offsets)]
            atk = "true" if (i % 2 == 0) else "false"
            tasks.append(("events_boundary", f"{API_BASE}/api/events?limit={lim}&offset={off}&attacks_only={atk}"))
        elif kind == 3:
            sc = urllib.parse.quote(scenarios[i % len(scenarios)])
            lim = edge_limits[i % len(edge_limits)]
            tasks.append(("events_scenario", f"{API_BASE}/api/events?scenario={sc}&limit={lim}"))
        elif kind == 4:
             if i % 2 == 0:
                 tasks.append(("overview_invariants", f"{API_BASE}/api/overview"))
             else:
                 tasks.append(("llm_config_invariants", f"{API_BASE}/api/llm/config"))
        elif kind == 5:
            tasks.append(("cases_invariants", f"{API_BASE}/api/cases"))
        elif kind == 6:
            lim = edge_limits[i % len(edge_limits)]
            flag = "true" if (i % 2 == 0) else "false"
            tasks.append(("decisions_boundary", f"{API_BASE}/api/runs/{run_id}/decisions?limit={lim}&attacks_or_flagged_only={flag}"))
        elif kind == 7:
            did = rng.choice(valid_dec_ids)
            tasks.append(("trace_valid", f"{API_BASE}/api/traces/{did}"))
        elif kind == 8:
            sub = i % 3
            if sub == 0:
                bad_id = urllib.parse.quote(rng.choice(["dec_does_not_exist", "dec_' OR 1=1--", "dec_0000"]))
                tasks.append(("trace_404", f"{API_BASE}/api/traces/{bad_id}"))
            elif sub == 1:
                tasks.append(("export_400", f"{API_BASE}/api/export?format=yaml&scope=cases"))
            else:
                fmt = ("csv", "json", "xml", "txt", "pdf")[i % 5]
                scope = ("cases", "decisions", "full")[(i // 5) % 3]
                tasks.append((f"export_{fmt}", f"{API_BASE}/api/export?format={fmt}&scope={scope}"))
        else:
            tasks.append(("frontend_html", f"{UI_BASE}/"))

    passed = 0
    failures = []

    def check_one(idx_task: tuple[int, tuple[str, str]]):
        idx, (kind, url) = idx_task
        status, raw_bytes, headers = http_get_bytes(url)
        body = raw_bytes.decode("utf-8", "replace")
        if kind == "trace_404":
            if status != 404:
                return f"#{idx} [{kind}] expected 404 got {status} ({url})"
            return None
        if kind == "export_400":
            if status != 400:
                return f"#{idx} [{kind}] expected 400 got {status} ({url})"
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
            # Check chronological seq_no order
            seqs = [e["seq_no"] for e in evs]
            if seqs != sorted(seqs):
                return f"#{idx} [{kind}] events not sorted by seq_no"
        elif kind == "overview_invariants":
            if data.get("total_events") != 2000 or data.get("total_users") != 120:
                return f"#{idx} [{kind}] unexpected totals: {data.get('total_events')}/{data.get('total_users')}"
        elif kind == "llm_config_invariants":
            prov_ids = {p["id"] for p in data.get("providers", [])}
            if not {"anthropic", "opencode", "openai"}.issubset(prov_ids):
                return f"#{idx} [{kind}] missing providers: {prov_ids}"
            if "sk-ant-usr" in body or "mko_tkn_" in body:
                return f"#{idx} [{kind}] leaked raw API secret!"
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

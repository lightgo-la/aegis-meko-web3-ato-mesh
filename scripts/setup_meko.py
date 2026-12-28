"""Initialize Meko Cloud datapacks, upload Web3 fraud playbook, and seed known attacker patterns."""
import base64
import hashlib
import json
import os
import pathlib
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_env(env_path: pathlib.Path) -> None:
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        clean_v = v.strip()
        if len(clean_v) >= 2 and clean_v[0] == clean_v[-1] and clean_v[0] in ("'", '"'):
            clean_v = clean_v[1:-1]
        os.environ.setdefault(k.strip(), clean_v)


def mcp_call(mcp_url: str, token: str, tool_name: str, arguments: dict, req_id: int = 1) -> dict:
    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }).encode("utf-8")
    req = urllib.request.Request(mcp_url, data=payload, method="POST")
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/json, text/event-stream")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30) as resp:
        content_type = (resp.headers.get("Content-Type") or "").lower()
        raw = resp.read().decode("utf-8", "replace")

    sse_frames: list[str] = []
    if "text/event-stream" in content_type or raw.lstrip().startswith(("event:", "data:")):
        cur_data: list[str] = []
        for line in raw.splitlines():
            clean_line = line.rstrip("\r")
            if not clean_line.strip():
                if cur_data:
                    sse_frames.append("\n".join(cur_data))
                    cur_data.clear()
                continue
            if clean_line.startswith("data:"):
                part = clean_line[5:]
                if part.startswith(" "):
                    part = part[1:]
                if part:
                    cur_data.append(part)
        if cur_data:
            sse_frames.append("\n".join(cur_data))

    if sse_frames:
        chosen = next(
            (f for f in reversed(sse_frames) if '"result"' in f or '"error"' in f),
            sse_frames[-1],
        )
        parsed = json.loads(chosen)
    else:
        parsed = json.loads(raw)

    if "error" in parsed:
        raise RuntimeError(f"MCP error in {tool_name}: {parsed['error']}")
    return parsed.get("result", {})


def parse_tool_text(result: dict) -> dict | str:
    content = result.get("content", [])
    if not content:
        return result
    txt = content[0].get("text", "")
    try:
        return json.loads(txt)
    except Exception:
        return txt


def s3_presigned_post(url: str, fields: dict, filename: str, raw_bytes: bytes, content_type: str) -> int:
    boundary = f"----MekoBoundary{uuid.uuid4().hex}"
    parts: list[bytes] = []
    for key, val in fields.items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{key}"\r\n\r\n'
            f"{val}\r\n".encode("utf-8")
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
    )
    parts.append(raw_bytes)
    parts.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(parts)

    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    req.add_header("Content-Length", str(len(body)))
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.status


def main() -> None:
    load_env(ROOT / ".env")
    token = os.environ["MEKO_API_KEY"]
    mcp_url = os.environ.get("MEKO_MCP_URL", "https://mcp.mekodata.ai/mcp")
    signal_dp = os.environ["MEKO_SIGNAL_DATAPACK_ID"]
    pattern_dp = os.environ["MEKO_PATTERN_DATAPACK_ID"]

    print(f"Signal Datapack : {signal_dp}")
    print(f"Pattern Datapack: {pattern_dp}")

    conv_res = parse_tool_text(
        mcp_call(
            mcp_url,
            token,
            "conversation_create",
            {
                "datapack_id": pattern_dp,
                "agent_id": "security_admin",
                "title": "Web3 ATO Playbook & Historical Attackers Seed",
            },
            req_id=1,
        )
    )
    conv_id = conv_res.get("conversation_id") or conv_res.get("id")
    print("Pattern seed conversation:", conv_id)

    playbook_path = ROOT / "playbooks" / "web3_ato_playbook.md"
    raw_bytes = playbook_path.read_bytes()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    head_b64 = base64.b64encode(raw_bytes[:4096]).decode("ascii")

    existing_kb = parse_tool_text(
        mcp_call(
            mcp_url,
            token,
            "knowledgebase_search",
            {
                "query": "Web3 Account Takeover Fraud Detection Playbook",
                "conversation_id": conv_id,
                "datapack_id": pattern_dp,
                "agent_id": "security_admin",
                "limit": 3,
            },
            req_id=2,
        )
    )
    if isinstance(existing_kb, dict) and existing_kb.get("count", 0) > 0:
        print("Playbook already indexed in Knowledge Base:", existing_kb.get("count"))
    else:
        upload_res = parse_tool_text(
            mcp_call(
                mcp_url,
                token,
                "knowledgebase_upload_document",
                {
                    "filename": "web3_ato_playbook.md",
                    "size": len(raw_bytes),
                    "content_hash": sha256_hex,
                    "conversation_id": conv_id,
                    "content_head_base64": head_b64,
                    "datapack_id": pattern_dp,
                    "agent_id": "security_admin",
                },
                req_id=3,
            )
        )
        print("Upload presigned info keys:", list(upload_res.keys()) if isinstance(upload_res, dict) else upload_res)
        if isinstance(upload_res, dict) and "url" in upload_res and "fields" in upload_res:
            doc_key = upload_res["fields"].get("key") or upload_res.get("document_key")
            status = s3_presigned_post(
                upload_res["url"],
                upload_res["fields"],
                "web3_ato_playbook.md",
                raw_bytes,
                "text/markdown",
            )
            print("S3 multipart POST status:", status)
            if doc_key:
                status_res = parse_tool_text(
                    mcp_call(
                        mcp_url,
                        token,
                        "knowledgebase_document_status",
                        {
                            "document_key": doc_key,
                            "conversation_id": conv_id,
                            "datapack_id": pattern_dp,
                            "agent_id": "security_admin",
                        },
                        req_id=4,
                    )
                )
                print("Document status:", status_res)

    existing_mem = parse_tool_text(
        mcp_call(
            mcp_url,
            token,
            "memory_get_all",
            {
                "conversation_id": conv_id,
                "datapack_id": pattern_dp,
                "page": 1,
                "page_size": 20,
            },
            req_id=5,
        )
    )
    print("Existing pattern memories:", str(existing_mem)[:250])

    historical_patterns = [
        {
            "id": "PAT-DRAINER-01",
            "text": (
                "CONFIRMED ATTACKER PATTERN [PAT-DRAINER-01]: Attacker uses Tor exit ASN AS205100 "
                "or device fingerprint dev_hijack_phantom_99, triggers 2FA/whitelist reset within 30m, "
                "sends 0.001 ETH dust probe, then executes unlimited ERC-20 approve to spender "
                "0xdeadbeef0000000000000000000000000000d4a1 (Inferno Drainer v4)."
            ),
            "meta": {"pattern_id": "PAT-DRAINER-01", "pattern_type": "confirmed_ato", "severity": "critical"},
        },
        {
            "id": "PAT-RING-02",
            "text": (
                "CONFIRMED ATTACKER PATTERN [PAT-RING-02]: Cross-account fraud ring operating from "
                "subnet 185.220.101.0/24 and extension sig ext_spoof_rabby_v2; performs micro USDC "
                "test transfers ($1.50) across multiple victim accounts before batch bridge exit to "
                "0xbadc0de00000000000000000000000000000f00d."
            ),
            "meta": {"pattern_id": "PAT-RING-02", "pattern_type": "confirmed_ato", "severity": "critical"},
        },
    ]

    existing_shared = parse_tool_text(
        mcp_call(
            mcp_url,
            token,
            "context_search",
            {
                "query": "CONFIRMED ATTACKER PATTERN PAT-DRAINER-01 PAT-RING-02",
                "conversation_id": conv_id,
                "datapack_id": pattern_dp,
                "agent_id": "threat_intel_agent",
                "limit": 10,
            },
            req_id=6,
        )
    )

    existing_str = json.dumps(existing_mem) + " " + json.dumps(existing_shared)
    mem_ids: list[str] = []
    for idx, pat in enumerate(historical_patterns, start=1):
        if pat["id"] in existing_str:
            print(f"Pattern {pat['id']} already exists, skipping.")
            continue
        res = parse_tool_text(
            mcp_call(
                mcp_url,
                token,
                "memory_add",
                {
                    "text": pat["text"],
                    "conversation_id": conv_id,
                    "agent_id": "threat_intel_agent",
                    "datapack_id": pattern_dp,
                    "metadata": json.dumps(pat["meta"]),
                },
                req_id=10 + idx,
            )
        )
        print(f"Seeded {pat['id']}:", res)
        if isinstance(res, dict):
            results = res.get("results") or []
            for item in results:
                if isinstance(item, dict) and item.get("id"):
                    mem_ids.append(item["id"])
            mid = res.get("memory_id") or res.get("id")
            if mid:
                mem_ids.append(mid)

    if mem_ids:
        prom = parse_tool_text(
            mcp_call(
                mcp_url,
                token,
                "memory_promote",
                {
                    "conversation_id": conv_id,
                    "memory_ids": mem_ids,
                    "agent_id": "threat_intel_agent",
                    "datapack_id": pattern_dp,
                },
                req_id=20,
            )
        )
        print("Promoted confirmed patterns:", prom)


if __name__ == "__main__":
    main()

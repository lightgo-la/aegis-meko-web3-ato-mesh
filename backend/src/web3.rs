use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedWeb3Intent {
    pub protocol: &'static str,
    pub selector: String,
    pub method: &'static str,
    pub spender_or_target: Option<String>,
    pub raw_amount_hex: Option<String>,
    pub is_unlimited_approval: bool,
    pub is_gasless_permit: bool,
    pub deadline_unbounded: bool,
    pub risk_summary: String,
    pub countermeasure_kind: &'static str,
    pub countermeasure_calldata: Option<String>,
}

pub fn normalize_evm_address(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))?;
    if hex_body.len() != 40 || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{}", hex_body.to_ascii_lowercase()))
}

fn extract_word_address(word_hex: &str) -> Option<String> {
    if word_hex.len() != 64 || !word_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let addr_slice = &word_hex[24..64];
    if addr_slice.bytes().all(|b| b == b'0') {
        return None;
    }
    Some(format!("0x{}", addr_slice.to_ascii_lowercase()))
}

fn word_is_unlimited_uint(word_hex: &str) -> bool {
    if word_hex.len() != 64 || !word_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let upper_128 = &word_hex[..32];
    if upper_128.bytes().any(|b| b != b'0') {
        return true;
    }
    let lower_160_top = &word_hex[24..36];
    lower_160_top.eq_ignore_ascii_case("ffffffffffff")
}

fn word_is_nonzero(word_hex: &str) -> bool {
    word_hex.len() == 64
        && word_hex.bytes().all(|b| b.is_ascii_hexdigit())
        && word_hex.bytes().any(|b| b != b'0')
}

pub fn build_erc20_revoke_calldata(spender: Option<&str>) -> Option<String> {
    let addr = normalize_evm_address(spender?)?;
    Some(format!("0x095ea7b3{:0>64}{:0>64}", &addr[2..], "0"))
}

pub fn build_set_approval_for_all_revoke_calldata(operator: Option<&str>) -> Option<String> {
    let addr = normalize_evm_address(operator?)?;
    Some(format!("0xa22cb465{:0>64}{:0>64}", &addr[2..], "0"))
}

pub fn build_permit2_lockdown_calldata(token: Option<&str>, spender: Option<&str>) -> Option<String> {
    let sp = normalize_evm_address(spender?)?;
    let tok = token
        .and_then(normalize_evm_address)
        .unwrap_or_else(|| "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48".to_string());
    Some(format!(
        "0xcc53287f{:0>64}{:0>64}{:0>64}{:0>64}",
        "20",
        "1",
        &tok[2..],
        &sp[2..]
    ))
}

pub fn decode_evm_calldata(raw_hex: &str) -> Option<DecodedWeb3Intent> {
    let trimmed = raw_hex.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))?;
    if body.len() < 8 || body.len() % 2 != 0 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }

    let sel_lower = body[..8].to_ascii_lowercase();
    let selector = format!("0x{sel_lower}");
    let args = &body[8..];

    match sel_lower.as_str() {
        "095ea7b3" if args.len() >= 128 => {
            let spender = extract_word_address(&args[..64]);
            let amt_word = &args[64..128];
            let unlimited = word_is_unlimited_uint(amt_word);
            let revoke = build_erc20_revoke_calldata(spender.as_deref());
            let risk_summary = if unlimited {
                format!(
                    "Decoded ERC-20 approve(spender={}, amount=MAX_UINT256)",
                    spender.as_deref().unwrap_or("unknown")
                )
            } else if !word_is_nonzero(amt_word) {
                format!(
                    "Decoded ERC-20 allowance revocation approve(spender={}, 0)",
                    spender.as_deref().unwrap_or("unknown")
                )
            } else {
                format!(
                    "Decoded bounded ERC-20 approve(spender={})",
                    spender.as_deref().unwrap_or("unknown")
                )
            };
            Some(DecodedWeb3Intent {
                protocol: "EVM_CALLDATA",
                selector,
                method: if unlimited {
                    "ERC20_APPROVE_MAX_UINT256"
                } else {
                    "ERC20_APPROVE"
                },
                spender_or_target: spender,
                raw_amount_hex: Some(format!("0x{}", amt_word.to_ascii_lowercase())),
                is_unlimited_approval: unlimited,
                is_gasless_permit: false,
                deadline_unbounded: false,
                risk_summary,
                countermeasure_kind: "ERC20_REVOKE_APPROVE_0",
                countermeasure_calldata: revoke,
            })
        }
        "a22cb465" if args.len() >= 128 => {
            let operator = extract_word_address(&args[..64]);
            let approved = word_is_nonzero(&args[64..128]);
            let revoke = if approved {
                build_set_approval_for_all_revoke_calldata(operator.as_deref())
            } else {
                None
            };
            Some(DecodedWeb3Intent {
                protocol: "EVM_CALLDATA",
                selector,
                method: "ERC721_SET_APPROVAL_FOR_ALL",
                spender_or_target: operator.clone(),
                raw_amount_hex: None,
                is_unlimited_approval: approved,
                is_gasless_permit: false,
                deadline_unbounded: false,
                risk_summary: format!(
                    "Decoded NFT/MultiToken setApprovalForAll(operator={}, approved={approved})",
                    operator.as_deref().unwrap_or("unknown")
                ),
                countermeasure_kind: "ERC721_REVOKE_OPERATOR",
                countermeasure_calldata: revoke,
            })
        }
        "d505accf" if args.len() >= 256 => {
            let spender = extract_word_address(&args[64..128]);
            let val_word = &args[128..192];
            let deadline_word = &args[192..256];
            let unlimited = word_is_unlimited_uint(val_word);
            let deadline_far = word_is_unlimited_uint(deadline_word)
                || u64::from_str_radix(&deadline_word[48..64], 16).unwrap_or(0) > 4_000_000_000;
            let revoke = build_erc20_revoke_calldata(spender.as_deref());
            Some(DecodedWeb3Intent {
                protocol: "EVM_CALLDATA",
                selector,
                method: "EIP2612_PERMIT",
                spender_or_target: spender.clone(),
                raw_amount_hex: Some(format!("0x{}", val_word.to_ascii_lowercase())),
                is_unlimited_approval: unlimited,
                is_gasless_permit: true,
                deadline_unbounded: deadline_far,
                risk_summary: format!(
                    "Decoded EIP-2612 permit(spender={}, unlimited={unlimited})",
                    spender.as_deref().unwrap_or("unknown")
                ),
                countermeasure_kind: "ERC20_REVOKE_APPROVE_0",
                countermeasure_calldata: revoke,
            })
        }
        "a9059cbb" if args.len() >= 128 => {
            let to = extract_word_address(&args[..64]);
            let amt_word = &args[64..128];
            Some(DecodedWeb3Intent {
                protocol: "EVM_CALLDATA",
                selector,
                method: "ERC20_TRANSFER",
                spender_or_target: to.clone(),
                raw_amount_hex: Some(format!("0x{}", amt_word.to_ascii_lowercase())),
                is_unlimited_approval: false,
                is_gasless_permit: false,
                deadline_unbounded: false,
                risk_summary: format!(
                    "Decoded ERC-20 transfer(to={})",
                    to.as_deref().unwrap_or("unknown")
                ),
                countermeasure_kind: "SESSION_FREEZE",
                countermeasure_calldata: None,
            })
        }
        "23b872dd" if args.len() >= 192 => {
            let to = extract_word_address(&args[64..128]);
            let amt_word = &args[128..192];
            Some(DecodedWeb3Intent {
                protocol: "EVM_CALLDATA",
                selector,
                method: "ERC20_TRANSFER_FROM",
                spender_or_target: to.clone(),
                raw_amount_hex: Some(format!("0x{}", amt_word.to_ascii_lowercase())),
                is_unlimited_approval: false,
                is_gasless_permit: false,
                deadline_unbounded: false,
                risk_summary: format!(
                    "Decoded ERC-20 transferFrom(to={})",
                    to.as_deref().unwrap_or("unknown")
                ),
                countermeasure_kind: "SESSION_FREEZE",
                countermeasure_calldata: None,
            })
        }
        _ => Some(DecodedWeb3Intent {
            protocol: "EVM_CALLDATA",
            selector: selector.clone(),
            method: "CUSTOM_CONTRACT_CALL",
            spender_or_target: None,
            raw_amount_hex: None,
            is_unlimited_approval: false,
            is_gasless_permit: false,
            deadline_unbounded: false,
            risk_summary: format!("Decoded contract call with selector {selector}"),
            countermeasure_kind: "SESSION_FREEZE",
            countermeasure_calldata: None,
        }),
    }
}

fn value_looks_unlimited(raw: &str) -> bool {
    let clean = raw.trim();
    if clean.is_empty() {
        return false;
    }
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        let trimmed_zeros = hex.trim_start_matches('0');
        return trimmed_zeros.len() >= 33
            || trimmed_zeros.eq_ignore_ascii_case("ffffffffffffffffffffffffffffffffffffffff");
    }
    clean.len() >= 39
        || clean.starts_with("1461501637330902918203684832716283019655")
        || clean.starts_with("1157920892373161954235709850086879078532")
}

fn deadline_looks_unbounded(raw: &str) -> bool {
    let clean = raw.trim();
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        return hex.trim_start_matches('0').len() >= 9;
    }
    clean.parse::<u128>().unwrap_or(0) > 4_000_000_000
}

fn json_val_to_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

pub fn decode_eip712_typed_data(typed_data: &Value) -> Option<DecodedWeb3Intent> {
    let parsed_owned: Value;
    let obj = if let Some(s) = typed_data.as_str() {
        parsed_owned = serde_json::from_str(s).ok()?;
        &parsed_owned
    } else if typed_data.is_object() {
        typed_data
    } else {
        return None;
    };

    let primary = obj
        .get("primaryType")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let message = obj.get("message")?;
    let domain_name = obj
        .get("domain")
        .and_then(|d| d.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("EIP712");

    let spender_raw = message
        .get("spender")
        .or_else(|| message.get("operator"))
        .or_else(|| message.get("offerer"))
        .and_then(|v| v.as_str());
    let spender = spender_raw.and_then(normalize_evm_address);

    let details = message.get("details");
    let first_batch = message
        .get("details")
        .and_then(|d| d.as_array())
        .and_then(|arr| arr.first());

    let token_addr = details
        .and_then(|d| d.get("token"))
        .or_else(|| first_batch.and_then(|d| d.get("token")))
        .and_then(|v| v.as_str())
        .and_then(normalize_evm_address);

    let amount_str = details
        .and_then(|d| d.get("amount"))
        .or_else(|| first_batch.and_then(|d| d.get("amount")))
        .or_else(|| message.get("value"))
        .or_else(|| message.get("amount"))
        .map(json_val_to_str)
        .unwrap_or_default();

    let deadline_str = message
        .get("sigDeadline")
        .or_else(|| message.get("deadline"))
        .or_else(|| details.and_then(|d| d.get("expiration")))
        .map(json_val_to_str)
        .unwrap_or_default();

    let is_permit2 = primary.eq_ignore_ascii_case("PermitSingle")
        || primary.eq_ignore_ascii_case("PermitBatch")
        || domain_name.eq_ignore_ascii_case("Permit2");
    let is_permit = is_permit2 || primary.eq_ignore_ascii_case("Permit");
    if !is_permit && spender.is_none() {
        return None;
    }

    let unlimited = value_looks_unlimited(&amount_str);
    let unbounded_dl = deadline_looks_unbounded(&deadline_str);

    let (method, cm_kind, cm_calldata) = if is_permit2 {
        (
            "PERMIT2_GASLESS_APPROVAL",
            "PERMIT2_LOCKDOWN",
            build_permit2_lockdown_calldata(token_addr.as_deref(), spender.as_deref()),
        )
    } else {
        (
            "EIP2612_GASLESS_PERMIT",
            "ERC20_REVOKE_APPROVE_0",
            build_erc20_revoke_calldata(spender.as_deref()),
        )
    };

    Some(DecodedWeb3Intent {
        protocol: "EIP712_TYPED_DATA",
        selector: if is_permit2 {
            "Permit2::PermitSingle".to_string()
        } else {
            format!("{domain_name}::{primary}")
        },
        method,
        spender_or_target: spender.clone(),
        raw_amount_hex: if amount_str.is_empty() {
            None
        } else {
            Some(amount_str)
        },
        is_unlimited_approval: unlimited,
        is_gasless_permit: true,
        deadline_unbounded: unbounded_dl,
        risk_summary: format!(
            "Decoded gasless EIP-712 {primary} (domain={domain_name}, spender={}, unlimited={unlimited}, long_deadline={unbounded_dl})",
            spender.as_deref().unwrap_or("unknown")
        ),
        countermeasure_kind: cm_kind,
        countermeasure_calldata: cm_calldata,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decodes_erc20_max_uint256_approve_and_generates_revoke() {
        let calldata = "0x095ea7b3000000000000000000000000deadbeef0000000000000000000000000000d4a1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let decoded = decode_evm_calldata(calldata).expect("valid approve calldata");
        assert_eq!(decoded.method, "ERC20_APPROVE_MAX_UINT256");
        assert!(decoded.is_unlimited_approval);
        assert_eq!(
            decoded.spender_or_target.as_deref(),
            Some("0xdeadbeef0000000000000000000000000000d4a1")
        );
        let revoke = decoded.countermeasure_calldata.expect("revoke calldata");
        assert_eq!(revoke.len(), 138);
        assert!(revoke.ends_with(&"0".repeat(64)));
    }

    #[test]
    fn decodes_bounded_approve_vs_set_approval_for_all() {
        let bounded = "0x095ea7b3000000000000000000000000cafebabe000000000000000000000000000099990000000000000000000000000000000000000000000000000000000005f5e100";
        let d_bounded = decode_evm_calldata(bounded).expect("bounded approve");
        assert_eq!(d_bounded.method, "ERC20_APPROVE");
        assert!(!d_bounded.is_unlimited_approval);

        let nft_all = "0xa22cb465000000000000000000000000cafebabe000000000000000000000000000099990000000000000000000000000000000000000000000000000000000000000001";
        let d_nft = decode_evm_calldata(nft_all).expect("setApprovalForAll");
        assert_eq!(d_nft.method, "ERC721_SET_APPROVAL_FOR_ALL");
        assert!(d_nft.is_unlimited_approval);
        assert!(d_nft
            .countermeasure_calldata
            .as_deref()
            .unwrap_or("")
            .starts_with("0xa22cb465"));
    }

    #[test]
    fn decodes_uniswap_permit2_gasless_drainer_payload() {
        let permit2 = json!({
            "domain": {
                "name": "Permit2",
                "chainId": 1,
                "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"
            },
            "primaryType": "PermitSingle",
            "message": {
                "details": {
                    "token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "amount": "1461501637330902918203684832716283019655932542975",
                    "expiration": "281474976710655",
                    "nonce": 0
                },
                "spender": "0xCafeBabe00000000000000000000000000009999",
                "sigDeadline": "281474976710655"
            }
        });
        let decoded = decode_eip712_typed_data(&permit2).expect("valid Permit2");
        assert_eq!(decoded.method, "PERMIT2_GASLESS_APPROVAL");
        assert!(decoded.is_unlimited_approval);
        assert!(decoded.is_gasless_permit);
        assert!(decoded.deadline_unbounded);
        assert_eq!(decoded.countermeasure_kind, "PERMIT2_LOCKDOWN");
        assert!(decoded
            .countermeasure_calldata
            .as_deref()
            .unwrap_or("")
            .starts_with("0xcc53287f"));
    }
}

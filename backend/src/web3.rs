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
    if word_hex[..40].bytes().any(|b| b != b'0') {
        return true;
    }
    word_hex[40..48].eq_ignore_ascii_case("ffffffff")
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

pub fn build_permit2_lockdown_batch_calldata(
    tokens: &[&str],
    spender: Option<&str>,
) -> Option<String> {
    let sp = normalize_evm_address(spender?)?;
    let mut normalized_tokens: Vec<String> = Vec::new();
    for raw_tok in tokens {
        if let Some(t) = normalize_evm_address(raw_tok) {
            if !normalized_tokens.contains(&t) {
                normalized_tokens.push(t);
            }
        }
    }
    if normalized_tokens.is_empty() {
        return None;
    }

    let count_hex = format!("{:x}", normalized_tokens.len());
    let mut out = format!("0xcc53287f{:0>64}{:0>64}", "20", count_hex);
    for tok in &normalized_tokens {
        out.push_str(&format!("{:0>64}{:0>64}", &tok[2..], &sp[2..]));
    }
    Some(out)
}

fn parse_u256_be_bytes(raw: &str) -> Option<[u8; 32]> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let nz = hex.trim_start_matches('0');
        if nz.is_empty() {
            return Some([0u8; 32]);
        }
        if nz.len() > 64 {
            return None;
        }
        let padded = format!("{nz:0>64}");
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&padded[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(out);
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc = [0u8; 32];
    for &b in s.as_bytes() {
        let digit = (b - b'0') as u16;
        let mut carry = digit;
        for byte in acc.iter_mut().rev() {
            let prod = (*byte as u16) * 10 + carry;
            *byte = (prod & 0xff) as u8;
            carry = prod >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(acc)
}

pub fn build_permit2_invalidate_nonce_calldata(nonce_raw: Option<&str>) -> String {
    let nonce_bytes = nonce_raw.and_then(parse_u256_be_bytes).unwrap_or([0u8; 32]);
    let mut word_pos_bytes = [0u8; 32];
    word_pos_bytes[1..32].copy_from_slice(&nonce_bytes[0..31]);

    let bit_pos = nonce_bytes[31] as usize;
    let mut mask_bytes = [0u8; 32];
    mask_bytes[31 - (bit_pos / 8)] = 1u8 << (bit_pos % 8);

    let mut out = String::with_capacity(138);
    out.push_str("0x3ff9dcb1");
    for b in &word_pos_bytes {
        out.push_str(&format!("{b:02x}"));
    }
    for b in &mask_bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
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
        "39509351" if args.len() >= 128 => {
            let spender = extract_word_address(&args[..64]);
            let added_word = &args[64..128];
            let unlimited = word_is_unlimited_uint(added_word);
            let revoke = build_erc20_revoke_calldata(spender.as_deref());
            Some(DecodedWeb3Intent {
                protocol: "EVM_CALLDATA",
                selector,
                method: if unlimited {
                    "ERC20_APPROVE_MAX_UINT256"
                } else {
                    "ERC20_INCREASE_ALLOWANCE"
                },
                spender_or_target: spender.clone(),
                raw_amount_hex: Some(format!("0x{}", added_word.to_ascii_lowercase())),
                is_unlimited_approval: unlimited,
                is_gasless_permit: false,
                deadline_unbounded: false,
                risk_summary: if unlimited {
                    format!(
                        "Decoded ERC-20 increaseAllowance(spender={}, addedValue=MAX_UINT256)",
                        spender.as_deref().unwrap_or("unknown")
                    )
                } else {
                    format!(
                        "Decoded bounded ERC-20 increaseAllowance(spender={})",
                        spender.as_deref().unwrap_or("unknown")
                    )
                },
                countermeasure_kind: "ERC20_REVOKE_APPROVE_0",
                countermeasure_calldata: revoke,
            })
        }
        "8fcbaf0c" if args.len() >= 512 => {
            let spender = extract_word_address(&args[64..128]);
            let expiry_word = &args[192..256];
            let allowed = word_is_nonzero(&args[256..320]);
            let deadline_far = expiry_word[..48].bytes().any(|b| b != b'0')
                || u64::from_str_radix(&expiry_word[48..64], 16).unwrap_or(0) > 4_000_000_000;
            let revoke = if allowed {
                build_erc20_revoke_calldata(spender.as_deref())
            } else {
                None
            };
            Some(DecodedWeb3Intent {
                protocol: "EVM_CALLDATA",
                selector,
                method: "DAI_PERMIT",
                spender_or_target: spender.clone(),
                raw_amount_hex: Some(if allowed {
                    "MAX_BOOL_ALLOWED".to_string()
                } else {
                    "0x0".to_string()
                }),
                is_unlimited_approval: allowed,
                is_gasless_permit: true,
                deadline_unbounded: deadline_far,
                risk_summary: format!(
                    "Decoded DAI permit(spender={}, allowed={allowed})",
                    spender.as_deref().unwrap_or("unknown")
                ),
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
        "d505accf" if args.len() >= 448 => {
            let spender = extract_word_address(&args[64..128]);
            let val_word = &args[128..192];
            let deadline_word = &args[192..256];
            let unlimited = word_is_unlimited_uint(val_word);
            let deadline_far = deadline_word[..48].bytes().any(|b| b != b'0')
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
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let trimmed_zeros = hex.trim_start_matches('0');
        return trimmed_zeros.len() >= 25
            || (trimmed_zeros.len() == 24
                && trimmed_zeros[..8].eq_ignore_ascii_case("ffffffff"));
    }
    if let Some(e_pos) = clean.find(['e', 'E']) {
        let (mantissa, exp_part) = (&clean[..e_pos], &clean[e_pos + 1..]);
        let dot_count = mantissa.bytes().filter(|&b| b == b'.').count();
        let has_nonzero_digit = mantissa
            .bytes()
            .any(|b| b.is_ascii_digit() && b != b'0');
        let mantissa_ok = !mantissa.is_empty()
            && !mantissa.starts_with('-')
            && dot_count <= 1
            && has_nonzero_digit
            && mantissa
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.' || b == b'+');
        if !mantissa_ok || exp_part.starts_with('-') {
            return false;
        }
        let exp_str = exp_part.strip_prefix('+').unwrap_or(exp_part);
        if !exp_str.is_empty() && exp_str.bytes().all(|b| b.is_ascii_digit()) {
            let exp_nz = exp_str.trim_start_matches('0');
            if exp_nz.len() > 8 {
                return true;
            }
            return exp_nz.parse::<u32>().unwrap_or(0) >= 28;
        }
        return false;
    }
    if !clean.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let trimmed_zeros = clean.trim_start_matches('0');
    trimmed_zeros.len() >= 29
}

fn deadline_looks_unbounded(raw: &str) -> bool {
    let clean = raw.trim();
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let trimmed = hex.trim_start_matches('0');
        if trimmed.len() > 16 {
            return true;
        }
        return u64::from_str_radix(trimmed, 16).unwrap_or(0) > 4_000_000_000;
    }
    if !clean.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let trimmed = clean.trim_start_matches('0');
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.len() > 38 {
        return true;
    }
    trimmed.parse::<u128>().unwrap_or(u128::MAX) > 4_000_000_000
}

fn json_val_to_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

pub fn amount_str_is_positive(raw: &str) -> bool {
    let clean = raw.trim();
    if clean.is_empty() || clean.starts_with('-') {
        return false;
    }
    if clean == "MAX_BOOL_ALLOWED" {
        return true;
    }
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        return !hex.is_empty()
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && hex.bytes().any(|b| b != b'0');
    }
    if let Some(e_pos) = clean.find(['e', 'E']) {
        let (mantissa, exp_part) = (&clean[..e_pos], &clean[e_pos + 1..]);
        let dot_count = mantissa.bytes().filter(|&b| b == b'.').count();
        let exp_digits = exp_part.strip_prefix(['+', '-']).unwrap_or(exp_part);
        return !mantissa.is_empty()
            && dot_count <= 1
            && mantissa
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.' || b == b'+')
            && mantissa.bytes().any(|b| b.is_ascii_digit() && b != b'0')
            && !exp_digits.is_empty()
            && exp_digits.bytes().all(|b| b.is_ascii_digit());
    }
    let body = clean.strip_prefix('+').unwrap_or(clean);
    !body.is_empty()
        && body.bytes().all(|b| b.is_ascii_digit())
        && body.bytes().any(|b| b != b'0')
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
        .unwrap_or("")
        .trim();
    let message = obj.get("message").filter(|m| m.is_object())?;
    let has_eip712_envelope =
        !primary.is_empty() || obj.get("domain").is_some() || obj.get("types").is_some();
    if !has_eip712_envelope {
        return None;
    }
    let domain_name = obj
        .get("domain")
        .and_then(|d| d.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("EIP712");

    let is_seaport = primary.eq_ignore_ascii_case("OrderComponents")
        || domain_name.eq_ignore_ascii_case("Seaport");
    if is_seaport {
        let offerer = message
            .get("offerer")
            .and_then(|v| v.as_str())
            .and_then(normalize_evm_address);
        let cons_arr = message
            .get("consideration")
            .and_then(|c| c.as_array());
        let recipient = cons_arr
            .and_then(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        item.get("recipient")
                            .and_then(|v| v.as_str())
                            .and_then(normalize_evm_address)
                    })
                    .find(|addr| offerer.as_ref().map(|o| o != addr).unwrap_or(true))
                    .or_else(|| {
                        arr.iter().find_map(|item| {
                            item.get("recipient")
                                .and_then(|v| v.as_str())
                                .and_then(normalize_evm_address)
                        })
                    })
            })
            .or_else(|| {
                message
                    .get("zone")
                    .and_then(|v| v.as_str())
                    .and_then(normalize_evm_address)
            });
        let offer_items = message
            .get("offer")
            .and_then(|o| o.as_array())
            .map_or(0, Vec::len);
        let consideration_items = cons_arr.map_or(0, Vec::len);
        let offerer_receives_nonzero = match (offerer.as_ref(), cons_arr) {
            (_, Some(arr)) if arr.is_empty() => false,
            (None, Some(_)) => false,
            (Some(off), Some(arr)) => arr.iter().any(|item| {
                let rec_matches = item
                    .get("recipient")
                    .and_then(|v| v.as_str())
                    .and_then(normalize_evm_address)
                    .as_ref()
                    == Some(off);
                if !rec_matches {
                    return false;
                }
                let start_opt = item.get("startAmount").map(json_val_to_str);
                let end_opt = item.get("endAmount").map(json_val_to_str);
                let has_any = start_opt.is_some() || end_opt.is_some();
                let start_ok = start_opt
                    .as_deref()
                    .map(amount_str_is_positive)
                    .unwrap_or(true);
                let end_ok = end_opt
                    .as_deref()
                    .map(amount_str_is_positive)
                    .unwrap_or(true);
                has_any && start_ok && end_ok
            }),
            (_, None) => offer_items == 0,
        };
        let zero_consideration_drain =
            offer_items > 0 && (consideration_items == 0 || !offerer_receives_nonzero);
        let end_time_str = message
            .get("endTime")
            .map(json_val_to_str)
            .unwrap_or_default();
        let unbounded_dl = deadline_looks_unbounded(&end_time_str);
        return Some(DecodedWeb3Intent {
            protocol: "EIP712_TYPED_DATA",
            selector: format!("{domain_name}::OrderComponents"),
            method: "SEAPORT_ORDER_SIGNATURE",
            spender_or_target: recipient.clone(),
            raw_amount_hex: None,
            is_unlimited_approval: zero_consideration_drain,
            is_gasless_permit: true,
            deadline_unbounded: unbounded_dl,
            risk_summary: format!(
                "Decoded gasless Seaport order (offer_items={offer_items}, consideration_items={consideration_items}, recipient={})",
                recipient.as_deref().unwrap_or("unspecified")
            ),
            countermeasure_kind: "SESSION_FREEZE",
            countermeasure_calldata: None,
        });
    }

    let spender_raw = message
        .get("spender")
        .or_else(|| message.get("operator"))
        .or_else(|| message.get("to"))
        .and_then(|v| v.as_str());
    let spender = spender_raw.and_then(normalize_evm_address);

    let details = message.get("details");
    let permitted = message.get("permitted");
    let is_eip3009 = primary.eq_ignore_ascii_case("TransferWithAuthorization")
        || primary.eq_ignore_ascii_case("ReceiveWithAuthorization");
    let is_sig_transfer = primary.eq_ignore_ascii_case("PermitTransferFrom")
        || primary.eq_ignore_ascii_case("PermitBatchTransferFrom")
        || primary.eq_ignore_ascii_case("PermitWitnessTransferFrom")
        || primary.eq_ignore_ascii_case("PermitBatchWitnessTransferFrom")
        || permitted.is_some();
    let batch_items = details
        .and_then(|d| d.as_array())
        .or_else(|| permitted.and_then(|p| p.as_array()));
    let is_batch = primary.eq_ignore_ascii_case("PermitBatch")
        || primary.eq_ignore_ascii_case("PermitBatchTransferFrom")
        || primary.eq_ignore_ascii_case("PermitBatchWitnessTransferFrom")
        || batch_items.is_some();

    let mut batch_tokens: Vec<String> = Vec::new();
    let mut any_batch_unlimited = false;
    let mut any_batch_unbounded_exp = false;
    let mut representative_amount = String::new();

    if let Some(arr) = batch_items {
        for item in arr {
            if let Some(tok) = item
                .get("token")
                .and_then(|v| v.as_str())
                .and_then(normalize_evm_address)
            {
                if !batch_tokens.contains(&tok) {
                    batch_tokens.push(tok);
                }
            }
            let item_amt = item.get("amount").map(json_val_to_str).unwrap_or_default();
            if value_looks_unlimited(&item_amt) {
                any_batch_unlimited = true;
                representative_amount = item_amt;
            } else if representative_amount.is_empty() && !item_amt.is_empty() {
                representative_amount = item_amt;
            }
            let item_exp = item
                .get("expiration")
                .map(json_val_to_str)
                .unwrap_or_default();
            if deadline_looks_unbounded(&item_exp) {
                any_batch_unbounded_exp = true;
            }
        }
    } else if let Some(tok) = details
        .and_then(|d| d.get("token"))
        .or_else(|| permitted.and_then(|p| p.get("token")))
        .and_then(|v| v.as_str())
        .and_then(normalize_evm_address)
    {
        batch_tokens.push(tok);
    }

    let amount_str = if !representative_amount.is_empty() {
        representative_amount
    } else {
        details
            .and_then(|d| d.get("amount"))
            .or_else(|| permitted.and_then(|p| p.get("amount")))
            .or_else(|| message.get("value"))
            .or_else(|| message.get("amount"))
            .map(json_val_to_str)
            .unwrap_or_default()
    };

    let allowed_bool = message
        .get("allowed")
        .and_then(|v| {
            v.as_bool()
                .or_else(|| v.as_str().map(|s| s.eq_ignore_ascii_case("true")))
        })
        .unwrap_or(false);

    let deadline_str = message
        .get("sigDeadline")
        .or_else(|| message.get("deadline"))
        .or_else(|| message.get("expiry"))
        .or_else(|| message.get("validBefore"))
        .or_else(|| details.and_then(|d| d.get("expiration")))
        .map(json_val_to_str)
        .unwrap_or_default();

    let is_permit2 = primary.eq_ignore_ascii_case("PermitSingle")
        || is_sig_transfer
        || is_batch
        || domain_name.eq_ignore_ascii_case("Permit2");
    let is_permit = is_permit2 || primary.eq_ignore_ascii_case("Permit") || is_eip3009;

    if !is_permit && spender.is_none() {
        let label_primary = if primary.is_empty() {
            "TypedMessage"
        } else {
            primary
        };
        return Some(DecodedWeb3Intent {
            protocol: "EIP712_TYPED_DATA",
            selector: format!("{domain_name}::{label_primary}"),
            method: "EIP712_CUSTOM_SIGNATURE",
            spender_or_target: None,
            raw_amount_hex: None,
            is_unlimited_approval: false,
            is_gasless_permit: false,
            deadline_unbounded: false,
            risk_summary: format!(
                "Decoded non-permit EIP-712 message {label_primary} (domain={domain_name})"
            ),
            countermeasure_kind: "SESSION_FREEZE",
            countermeasure_calldata: None,
        });
    }

    let unlimited =
        any_batch_unlimited || value_looks_unlimited(&amount_str) || (is_permit && allowed_bool);
    let unbounded_dl = any_batch_unbounded_exp || deadline_looks_unbounded(&deadline_str);

    let nonce_str = message
        .get("nonce")
        .or_else(|| details.and_then(|d| d.get("nonce")))
        .map(json_val_to_str);

    let tok_refs: Vec<&str> = batch_tokens.iter().map(String::as_str).collect();
    let (method, cm_kind, cm_calldata) = if is_eip3009 {
        ("EIP3009_GASLESS_TRANSFER", "SESSION_FREEZE", None)
    } else if is_sig_transfer {
        (
            "PERMIT2_GASLESS_APPROVAL",
            "PERMIT2_INVALIDATE_NONCES",
            Some(build_permit2_invalidate_nonce_calldata(
                nonce_str.as_deref(),
            )),
        )
    } else if is_permit2 {
        (
            "PERMIT2_GASLESS_APPROVAL",
            "PERMIT2_LOCKDOWN",
            build_permit2_lockdown_batch_calldata(&tok_refs, spender.as_deref()),
        )
    } else {
        (
            "EIP2612_GASLESS_PERMIT",
            "ERC20_REVOKE_APPROVE_0",
            build_erc20_revoke_calldata(spender.as_deref()),
        )
    };

    let selector_label = if is_sig_transfer {
        if is_batch {
            "Permit2::PermitBatchTransferFrom".to_string()
        } else {
            "Permit2::PermitTransferFrom".to_string()
        }
    } else if is_permit2 {
        if is_batch {
            "Permit2::PermitBatch".to_string()
        } else {
            "Permit2::PermitSingle".to_string()
        }
    } else {
        format!("{domain_name}::{primary}")
    };

    Some(DecodedWeb3Intent {
        protocol: "EIP712_TYPED_DATA",
        selector: selector_label,
        method,
        spender_or_target: spender.clone(),
        raw_amount_hex: if amount_str.is_empty() {
            if allowed_bool {
                Some("MAX_BOOL_ALLOWED".to_string())
            } else {
                None
            }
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

    #[test]
    fn catches_uint128_and_permit_batch_decoy_drainers_and_passes_10000_fuzz() {
        let uint128_max = "0x095ea7b3000000000000000000000000deadbeef0000000000000000000000000000d4a100000000000000000000000000000000ffffffffffffffffffffffffffffffff";
        let d128 = decode_evm_calldata(uint128_max).expect("uint128 max approve");
        assert!(d128.is_unlimited_approval);
        assert_eq!(d128.method, "ERC20_APPROVE_MAX_UINT256");

        let batch_decoy = json!({
            "domain": { "name": "Permit2", "chainId": 1 },
            "primaryType": "PermitBatch",
            "message": {
                "details": [
                    {
                        "token": "0x1111111111111111111111111111111111111111",
                        "amount": "100",
                        "expiration": "1750000000"
                    },
                    {
                        "token": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
                        "amount": "340282366920938463463374607431768211455",
                        "expiration": "281474976710655"
                    }
                ],
                "spender": "0xCafeBabe00000000000000000000000000009999",
                "sigDeadline": "1750000000"
            }
        });
        let dbatch = decode_eip712_typed_data(&batch_decoy).expect("valid PermitBatch");
        assert_eq!(dbatch.selector, "Permit2::PermitBatch");
        assert!(dbatch.is_unlimited_approval);
        assert!(dbatch.deadline_unbounded);
        let lockdown = dbatch.countermeasure_calldata.expect("multi-token lockdown");
        assert_eq!(lockdown.len(), 2 + 8 + 64 * 6);
        assert!(lockdown.contains("dac17f958d2ee523a2206206994597c13d831ec7"));

        assert!(!value_looks_unlimited("not_a_number_even_though_longer_than_40_chars_xxxx"));
        assert!(!value_looks_unlimited("0xZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"));

        let mut seed: u64 = 0xAE61_5EC0_2026;
        let mut next_u32 = || -> u32 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 32) as u32
        };
        let selectors = ["095ea7b3", "a22cb465", "d505accf", "a9059cbb", "23b872dd", "deadbeef"];
        for i in 0..10_000usize {
            let sel = selectors[(next_u32() as usize) % selectors.len()];
            let payload = match i % 5 {
                0 => format!("0x{sel}"),
                1 => format!("0x{sel}000"),
                2 => format!("0x{sel}zzzzzzzz"),
                3 => format!(
                    "0x{sel}000000000000000000000000{:040x}{:064x}",
                    (next_u32() as u64) + 1,
                    if i % 2 == 0 { u128::MAX } else { 500u128 }
                ),
                _ => format!(
                    "0x{sel}{}",
                    "f".repeat(256)
                ),
            };
            let res = decode_evm_calldata(&payload);
            if i % 5 == 1 || i % 5 == 2 {
                assert!(res.is_none());
            } else if let Some(d) = res {
                if let Some(cm) = d.countermeasure_calldata {
                    assert!(cm.starts_with("0x"));
                    assert_eq!((cm.len() - 2) % 2, 0);
                }
            }
        }
    }

    #[test]
    fn decodes_permit2_signature_transfer_arbitrary_precision_dai_and_custom_eip712() {
        let sig_transfer: Value = serde_json::from_str(
            r#"{
                "domain": { "name": "Permit2", "chainId": 1 },
                "primaryType": "PermitTransferFrom",
                "message": {
                    "permitted": {
                        "token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                        "amount": 115792089237316195423570985008687907853269984665640564039457584007913129639935
                    },
                    "spender": "0xCafeBabe00000000000000000000000000009999",
                    "nonce": 258,
                    "deadline": 4102444800
                }
            }"#,
        )
        .expect("arbitrary precision JSON");
        let dec_st = decode_eip712_typed_data(&sig_transfer).expect("PermitTransferFrom");
        assert_eq!(dec_st.selector, "Permit2::PermitTransferFrom");
        assert!(dec_st.is_unlimited_approval);
        assert!(dec_st.deadline_unbounded);
        assert_eq!(dec_st.countermeasure_kind, "PERMIT2_INVALIDATE_NONCES");
        assert!(dec_st
            .countermeasure_calldata
            .as_deref()
            .unwrap_or("")
            .starts_with("0x3ff9dcb1"));

        let dai_permit = json!({
            "domain": { "name": "Dai Stablecoin", "chainId": 1 },
            "primaryType": "Permit",
            "message": {
                "holder": "0xAa1100000000000000000000000000000000aA11",
                "spender": "0xDeadBeef0000000000000000000000000000D4A1",
                "nonce": 1,
                "expiry": 4102444800u64,
                "allowed": true
            }
        });
        let dec_dai = decode_eip712_typed_data(&dai_permit).expect("DAI boolean permit");
        assert!(dec_dai.is_unlimited_approval);
        assert!(dec_dai.deadline_unbounded);

        let seaport = json!({
            "domain": { "name": "Seaport", "version": "1.5" },
            "primaryType": "OrderComponents",
            "message": {
                "offerer": "0xAa1100000000000000000000000000000000aA11",
                "offer": [{ "itemType": 1, "token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" }],
                "consideration": [],
                "endTime": "4102444800"
            }
        });
        let dec_sea = decode_eip712_typed_data(&seaport).expect("Seaport zero-consideration order");
        assert_eq!(dec_sea.method, "SEAPORT_ORDER_SIGNATURE");
        assert!(dec_sea.is_unlimited_approval);
        assert!(dec_sea.countermeasure_calldata.is_none());

        let vote = json!({
            "domain": { "name": "Snapshot" },
            "primaryType": "Vote",
            "message": { "space": "dao.eth", "proposal": "0x1234", "choice": 1 }
        });
        let dec_vote = decode_eip712_typed_data(&vote).expect("benign governance vote");
        assert_eq!(dec_vote.method, "EIP712_CUSTOM_SIGNATURE");
        assert!(!dec_vote.is_unlimited_approval);
    }

    #[test]
    fn handles_max_uint256_deadlines_and_full_256bit_permit2_nonces() {
        let max_u256_dec =
            "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let max_u160_dec = "1461501637330902918203684832716283019655932542975";
        assert!(deadline_looks_unbounded(max_u256_dec));
        assert!(deadline_looks_unbounded(max_u160_dec));
        assert!(!deadline_looks_unbounded("1750000000"));
        assert!(!value_looks_unlimited("0e35"));
        assert!(!value_looks_unlimited(".e35"));
        assert!(value_looks_unlimited("1e999999999999"));

        // Full 256-bit Permit2 unordered nonce (= MAX_UINT256: wordPos = uint248::MAX, bitPos = 255)
        let sig_u256_nonce = json!({
            "domain": { "name": "Permit2", "chainId": 1 },
            "primaryType": "PermitTransferFrom",
            "message": {
                "permitted": {
                    "token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "amount": max_u256_dec
                },
                "spender": "0xCafeBabe00000000000000000000000000009999",
                "nonce": max_u256_dec,
                "deadline": max_u256_dec
            }
        });
        let dec = decode_eip712_typed_data(&sig_u256_nonce).expect("u256 PermitTransferFrom");
        assert!(dec.deadline_unbounded);
        assert!(dec.is_unlimited_approval);
        let cm = dec.countermeasure_calldata.expect("invalidateUnorderedNonces calldata");
        assert_eq!(cm.len(), 138);
        // wordPos = 0x00ff..ff (62 'f's), mask = 1 << 255 = 0x8000..00
        assert_eq!(
            cm,
            format!("0x3ff9dcb100{}8{}", "f".repeat(62), "0".repeat(63))
        );
    }

    #[test]
    fn catches_increase_allowance_dai_calldata_and_seaport_redirect_drain() {
        let inc_max = "0x39509351000000000000000000000000deadbeef0000000000000000000000000000d4a1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let d_inc = decode_evm_calldata(inc_max).expect("increaseAllowance");
        assert_eq!(d_inc.method, "ERC20_APPROVE_MAX_UINT256");
        assert!(d_inc.is_unlimited_approval);
        assert!(d_inc
            .countermeasure_calldata
            .as_deref()
            .unwrap_or("")
            .starts_with("0x095ea7b3"));

        let dai_cd = format!(
            "0x8fcbaf0c{:0>64}{:0>64}{:0>64}{:0>64}{:0>64}{:0>64}{:0>64}{:0>64}",
            "aa1100000000000000000000000000000000aa11",
            "deadbeef0000000000000000000000000000d4a1",
            "1",
            "f4865c00",
            "1",
            "1b",
            "1",
            "2"
        );
        let d_dai = decode_evm_calldata(&dai_cd).expect("DAI permit calldata");
        assert_eq!(d_dai.method, "DAI_PERMIT");
        assert!(d_dai.is_unlimited_approval);
        assert!(d_dai.deadline_unbounded);

        let seaport_redirect = json!({
            "domain": { "name": "Seaport", "version": "1.5" },
            "primaryType": "OrderComponents",
            "message": {
                "offerer": "0xAa1100000000000000000000000000000000aA11",
                "offer": [{ "itemType": 2, "token": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D", "identifierOrCriteria": "1" }],
                "consideration": [{
                    "itemType": 0,
                    "startAmount": "1",
                    "endAmount": "1",
                    "recipient": "0xCafeBabe00000000000000000000000000009999"
                }],
                "endTime": "4102444800"
            }
        });
        let dec_sea = decode_eip712_typed_data(&seaport_redirect).expect("Seaport redirect drain");
        assert!(dec_sea.is_unlimited_approval);
        assert_eq!(
            dec_sea.spender_or_target.as_deref(),
            Some("0xcafebabe00000000000000000000000000009999")
        );

        let seaport_dutch_zero = json!({
            "domain": { "name": "Seaport", "version": "1.5" },
            "primaryType": "OrderComponents",
            "message": {
                "offerer": "0xAa1100000000000000000000000000000000aA11",
                "offer": [{ "itemType": 2, "token": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D", "identifierOrCriteria": "1" }],
                "consideration": [{
                    "itemType": 0,
                    "startAmount": "1000000000000000000",
                    "endAmount": "0",
                    "recipient": "0xAa1100000000000000000000000000000000aA11"
                }],
                "endTime": "4102444800"
            }
        });
        let dec_dutch = decode_eip712_typed_data(&seaport_dutch_zero).expect("Seaport Dutch-auction-to-zero drain");
        assert!(dec_dutch.is_unlimited_approval);

        let eip3009 = json!({
            "domain": { "name": "USD Coin", "version": "2", "chainId": 1 },
            "primaryType": "TransferWithAuthorization",
            "message": {
                "from": "0xAa1100000000000000000000000000000000aA11",
                "to": "0xCafeBabe00000000000000000000000000009999",
                "value": "25000000000",
                "validAfter": 0,
                "validBefore": 4102444800u64,
                "nonce": "0x1234"
            }
        });
        let dec_3009 = decode_eip712_typed_data(&eip3009).expect("EIP-3009 TransferWithAuthorization");
        assert_eq!(dec_3009.method, "EIP3009_GASLESS_TRANSFER");
        assert!(dec_3009.is_gasless_permit);
        assert!(dec_3009.deadline_unbounded);
        assert_eq!(dec_3009.countermeasure_kind, "SESSION_FREEZE");
        assert!(dec_3009.countermeasure_calldata.is_none());
    }
}

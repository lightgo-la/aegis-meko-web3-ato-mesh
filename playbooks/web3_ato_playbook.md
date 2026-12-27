# Web3 Account Takeover (ATO) Fraud Detection Playbook

## 1. Core Principle: Cross-Channel Signal Correlation
Single signals (e.g., one failed login, a new browser extension, a 0.001 ETH transfer, or a 2FA reset ticket) may appear benign in isolation. Detection agents MUST check Meko collective memory (`web3-risk-signals`) and confirmed attack patterns (`web3-confirmed-patterns`) before deciding `ALLOW`, `STEP_UP`, or `BLOCK`.

## 2. Channel Risk Rules

### Rule L-01: Credential Stuffing & Anomalous Geo Velocity (Login Agent)
- 3+ failed logins within 15 minutes OR login from a Tor/VPN exit ASN or impossible travel (>800 km/h from baseline city).
- Action: Emit risk signal to `web3-risk-signals`. Decision: `STEP_UP` if standalone; escalate to `BLOCK` if paired with Device/Support/On-chain risk signals.

### Rule D-01: Wallet Extension Hijack / Spoofed Fingerprint (Device Agent)
- Unrecognized device fingerprint hash + new Web3 wallet extension signature or headless/automated user-agent during session takeover window.
- Action: Emit risk signal to `web3-risk-signals` with device hash & ASN. Query `web3-confirmed-patterns` for matching attacker device hashes.

### Rule S-01: Security Downgrade & Whitelist Bypass (Support Agent)
- Password reset, 2FA/MFA disable, or withdrawal address whitelist cooldown bypass request within 24 hours of a Login or Device risk signal.
- Action: High-severity cross-channel correlation. Decision: `BLOCK` pending manual identity verification, and emit `support_security_downgrade` risk signal.

### Rule T-01: Dust Probe -> Unlimited Approve -> Drainer Exit (On-Chain Transaction Agent)
- Classic Web3 ATO drain sequence:
  1. Micro test transfer (`<= 0.005 ETH` or `< $5` stablecoin) to an unverified destination, OR
  2. `ERC-20 Approve` with unlimited allowance (`MAX_UINT256`) to an unverified spender contract, OR
  3. High-value withdrawal (`>= 40%` of user balance) within 6 hours of Login/Device/Support risk signals.
- Action: If prior signals exist in `web3-risk-signals` OR spender/destination matches `web3-confirmed-patterns`, immediately `BLOCK` before asset drain completes and promote pattern if confirmed.

## 3. False Positive Guardrails (Allow Benign Behavior)
- **Known Travel / Hardware Upgrade**: A new IP or new device WITHOUT failed credential stuffing, WITHOUT security downgrade (2FA/whitelist reset), and WITHOUT drainer/dust-probe behavior should trigger `STEP_UP` (passkey/2FA check) or `ALLOW`, NOT `BLOCK`.
- **Routine DCA / Whitelisted Withdrawal**: Transfers to previously whitelisted cold wallets with matching baseline device and IP are `ALLOW` and MUST NOT pollute Meko memory.

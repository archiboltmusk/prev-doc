# Unified 3-App Ecosystem Architecture (MedLedger v2 Rail)

All three apps sit on the same append-only, zero-raw-PHI **MedLedger v2** event rail inside `Super-Doc`.

## Shared Trust & Data Contracts

| Layer | Repository | Role | Core Endpoints / Storage |
| :--- | :--- | :--- | :--- |
| **1. Doctor Personal** | `Super-Doc` | Verified NMR/HPR identity, Credential Vault, MedAlerts, 8s signed QR Rx | `POST /v1/keys/register`, `POST /v1/keys/{key_id}/revoke`, `POST /v1/rx/anchor`, `GET /v1/doctors/{doctor_id}/export` |
| **2. Office & Pharmacy** | `MedLedger Desk` *(Web/Tablet client over `Super-Doc`)* | Queue, QR verification, single-fill lock, Schedule H1/X statutory CSV register | `GET /v1/rx/verify/{event_hash}`, `POST /v1/rx/{event_hash}/dispense`, `GET /v1/revocations?since={delta_seq}`, `GET /v1/pharmacies/{pharmacy_id}/h1-register.csv` |
| **3. Patient Fitness + Vault** | `ABHA-WB` (`PulseVault`) | Daily fitness/recovery habit loop + encrypted local Rx vault + live `APP_BOUND` presentation QR | Local `MedLedgerRxVault.swift`, `POST /v1/consents`, `POST /v1/consents/{consent_id}/revoke`, `GET /v1/rx/verify/{event_hash}` |

## Canonical Signed QR Payload (`v: 2`)

```json
{
  "v": 2,
  "eid": "uuid",
  "doc": "NMR-WB-12345",
  "fac": "HFR-1029",
  "kid": "k_9a8f1",
  "pt": "hmac_patient_token",
  "n": "nonce_64b",
  "iat": 1797772000,
  "exp": 1798376800,
  "mf": 1,
  "mode": "in_person",
  "sc": "H1",
  "rx": [{"c": "rxnorm:313782", "s": "500mg BD 5d"}],
  "ph": "sha256_full_payload",
  "sig": "ed25519_sig_b64"
}
```

## Non-Negotiable Invariants
1. **Zero raw PHI on server:** Full prescriptions encrypt locally with patient `K_port` and live in `ABHA-WB` (`PulseVault`). Only blinded `patient_token` + SHA-256 `payload_hash` sync to `Super-Doc`.
2. **Offline-first OPD:** `ABDMAdapter` (`app/abdm_adapter.py`) queues events locally when ABDM gateway credentials are absent or unreachable.
3. **Anti-fraud & regulatory gates:**
   - Schedule `X` prohibited in `video`/`audio` teleconsults (`HTTP 403`).
   - Schedule `H1`/`X` dispense requires `APP_BOUND` holder presentation (`HTTP 403` for screenshots).
   - Replay / duplicate fills blocked atomically (`HTTP 409`).
   - `analytics` consent revocation immediately sets `dp_eligible = False` while keeping statutory `DispenseReceipt` audit rows intact.

## Monetization Triggers
- **SuperDoc (Doctor):** Core identity, vault & 8s QR Rx = free forever; optional ₹999/yr Pro (44ADA tax pack, priority locum alerts) + hospital locum placement fee.
- **MedLedger Desk (Pharmacy/Office):** Starter scanner free (≤50 scans/mo); flat ₹499–₹999/mo per counter once store hits ≥20 scans/day (audit-ready H1/X register + repeat-fill lock).
- **PulseVault / `ABHA-WB` (Patient):** Core fitness tracking & Rx vault free forever; optional ₹199/mo or ₹999/yr advanced recovery/posture analytics + transparent direct lab bookings.
- **Network Rail (Year 2–3):** Per-clean-claim API (TPAs/insurers at ≥50k events/mo) + `k ≥ 50` DP-protected outcomes queries (at ≥500k consented longitudinal patients).

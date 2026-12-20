# PREV Doc

**The Credential & Skill Club for Doctors** — unify medical certificates, earn a verified **Skillwise Rank**, receive zero-noise **MedAlerts**, and unlock health, gear, and locum perks.

## Architecture Overview

PREV Doc operates as a closed-loop platform built around four core engines:

1. **Identity & Zero-Friction Onboarding (`NMR + ABDM HPR`)**
   - Instant verification via National Medical Register (NMR) / State Medical Council ID and ABDM Healthcare Professionals Registry (HPR).
   - Cryptographic **"Verified Active Doctor"** status without exposing sensitive personal IDs to third parties.

2. **Credential Vault & QR Procedural Logbook**
   - OCR-parsed wallet for MBBS/PG degrees, State Council renewals, Good Standing certificates, bond NOCs, and BLS/ACLS/ATLS cards.
   - Anonymized procedural logbook with **3-second consultant QR sign-offs** to convert hands-on clinical volume into verifiable proof.

3. **Skillwise Rank Engine (0–900 Score)**
   - Specialty-normalized percentile across four weighted tracks with anti-gaming verification and automatic expiry decay:

   | Rank Track | Weight | Verified Inputs | Refresh Rule |
   | :--- | :--- | :--- | :--- |
   | **Emergency & Resuscitation** | 30% | BLS, ACLS, ATLS, PALS, ICU drills | Card validity (2 yrs) |
   | **Procedural Competence** | 30% | QR-signed logbook cases, skills labs | Rolling 24-month window |
   | **Compliance & CME** | 20% | Active SMC/NMR status, annual CME hours | Annual state target |
   | **Academic & Research** | 20% | PubMed/DOI papers, posters, fellowships | Base + 3-yr recency bonus |

4. **MedAlerts Radar, Locum Shifts & Club Perks**
   - **MedAlerts:** High-signal T-60/T-30/T-7 license expiry reminders, two-tap **Gap-to-CME** bookings, and Medical Officer / fellowship openings with **Bond ROI** math.
   - **Skill-Gated Locum & Teleconsult:** Instant ICU/ER shift matching with escrow payouts for doctors meeting active credential thresholds.
   - **Perks & 44ADA Tax Shield:** Tier-unlocked discounts on professional indemnity insurance, family preventive health panels, diagnostic gear, and Section 44ADA presumptive tax tools.

## Repository Contents

- `index.html` — Dark-mode landing page with interactive hero Skillwise card, 4-track simulator, and early-access waitlist form.
- `favicon.svg` — Custom dark-mode SVG app icon.

## Live Preview

Enable **GitHub Pages** (`Settings > Pages > Deploy from branch: main / root`) to publish `index.html` directly.

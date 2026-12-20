from datetime import date, timedelta
from sqlalchemy.orm import Session
from app.database import CredentialVault, DoctorProfile, MedAlert, ProcedureLog, SessionLocal, init_db
from app.scoring import compute_skillwise_score


def run_daily_automations(db: Session) -> dict:
    """Refresh Skillwise scores for all doctors and emit T-60/T-30/T-7 & Gap-to-CME alerts."""
    today = date.today()
    doctors = db.query(DoctorProfile).all()
    scores_updated = 0
    alerts_created = 0

    for doc in doctors:
        creds = db.query(CredentialVault).filter(CredentialVault.doctor_id == doc.id).all()
        procs = db.query(ProcedureLog).filter(ProcedureLog.doctor_id == doc.id).all()

        breakdown = compute_skillwise_score(doc, creds, procs, today=today)
        doc.total_score = breakdown.total_score
        doc.tier = breakdown.tier
        scores_updated += 1

        # 1. T-60 / T-30 / T-7 Credential Expiry Alerts
        for cred in creds:
            if not cred.expires_on:
                continue
            days_left = (cred.expires_on - today).days
            if days_left in (60, 30, 7, 1) or (0 <= days_left <= 30):
                title = f"{cred.title} expires in {days_left} days"
                exists = (
                    db.query(MedAlert)
                    .filter(MedAlert.doctor_id == doc.id, MedAlert.title == title)
                    .first()
                )
                if not exists:
                    db.add(
                        MedAlert(
                            doctor_id=doc.id,
                            alert_type="expiry",
                            title=title,
                            message=f"Renew {cred.title} before {cred.expires_on.isoformat()} to protect your Skillwise Rank.",
                            action_label="Book Renewal",
                        )
                    )
                    alerts_created += 1

        # 2. Gap-to-CME Concierge Alert
        if doc.cme_hours_annual < 20:
            gap = round(20 - doc.cme_hours_annual, 1)
            title = f"Gap-to-CME: {gap} hrs remaining"
            exists = (
                db.query(MedAlert)
                .filter(MedAlert.doctor_id == doc.id, MedAlert.title == title)
                .first()
            )
            if not exists:
                db.add(
                    MedAlert(
                        doctor_id=doc.id,
                        alert_type="gap_to_cme",
                        title=title,
                        message=f"Complete an NMC-accredited {gap}-hour online module this weekend to max out your Compliance track.",
                        action_label="Auto-Book CME",
                    )
                )
                alerts_created += 1

    db.commit()
    return {"doctors_refreshed": scores_updated, "alerts_created": alerts_created}


if __name__ == "__main__":
    init_db()
    with SessionLocal() as session:
        summary = run_daily_automations(session)
        print(f"PREV Doc daily automation complete: {summary}")

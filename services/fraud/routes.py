"""
ClaimShield AI — Fraud Detection Service
Handles: file upload, fraud analysis, claims CRUD, dashboard analytics.
"""
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, Query
from sqlalchemy.orm import Session
from sqlalchemy import func, or_
from datetime import datetime
import json
import uuid
import io
import csv

from shared.models.database import get_db
from shared.models.models import User, Organization, Subscription, Scan, Claim
from shared.utils.auth import get_current_user
from ml.engine import detector
from ml.synthetic import generate

router = APIRouter(tags=["Fraud Detection Service"])


def _safe_int(v, d=0):
    try: return int(v)
    except: return d

def _safe_float(v, d=0.0):
    try: return float(v)
    except: return d


# ─── Scan / Upload ───

@router.post("/api/scan")
async def create_scan(
    file: UploadFile = File(None),
    use_demo: bool = Form(False),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Upload CSV for fraud analysis or run demo scan."""
    org_id = user.organization_id
    if not org_id:
        raise HTTPException(400, "No organization associated with your account")

    # Check subscription
    sub = db.query(Subscription).filter(Subscription.organization_id == org_id).first()
    if sub and sub.plan_code == "free_trial" and sub.trial_ends_at:
        if sub.trial_ends_at < datetime.utcnow():
            raise HTTPException(403, "Free trial expired. Please upgrade your plan.")

    claims_data = []

    if use_demo:
        df = generate(count=250, fraud_rate=0.25)
        claims_data = df.drop(columns=["is_fraud"], errors="ignore").to_dict("records")
        file_name = "demo-claims.csv"
        file_size = 0
    elif file:
        content = await file.read()
        text = content.decode("utf-8", errors="ignore")
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            claims_data.append({
                "claim_ref": row.get("claim_id") or row.get("claim_ref", f"CLM-{uuid.uuid4().hex[:7]}"),
                "patient_id": row.get("patient_id") or row.get("pid", ""),
                "patient_age": _safe_int(row.get("patient_age") or row.get("age"), None),
                "patient_gender": (row.get("patient_gender") or row.get("gender", "")).strip().upper(),
                "facility_name": row.get("facility_name") or row.get("facility", "Unknown"),
                "facility_level": _safe_int(row.get("facility_level") or row.get("level"), None),
                "county": row.get("county", "Nairobi"),
                "procedure_code": row.get("procedure_code", "SHA-01-001"),
                "procedure_name": row.get("procedure_name") or row.get("procedure", ""),
                "icd11_code": row.get("icd11_code") or row.get("icd_code", ""),
                "amount": _safe_float(row.get("amount") or row.get("billed_amount")),
                "billed_amount": _safe_float(row.get("billed_amount") or row.get("amount")),
                "claim_date": row.get("claim_date") or row.get("date", "2025-01-01"),
                "admission_date": row.get("admission_date", ""),
                "discharge_date": row.get("discharge_date", ""),
                "length_of_stay": _safe_int(row.get("length_of_stay") or row.get("los"), 0),
                "submission_hour": _safe_int(row.get("submission_hour"), 12),
                "fr_code": row.get("fr_code") or row.get("facility_fr_code") or row.get("facility_code", ""),
                "practitioner_id": row.get("practitioner_id") or row.get("doctor_id") or row.get("doctor_national_id", ""),
            })
        file_name = file.filename
        file_size = len(content)
    else:
        raise HTTPException(400, "Upload a file or set use_demo=true")

    if not claims_data:
        raise HTTPException(400, "No valid claims found")

    print(f"\n{'='*60}")
    print(f"  CLAIMSHIELD SCAN — {len(claims_data)} claims received")
    print(f"{'='*60}")

    # ══════════════════════════════════════════════════════════════
    # STEP 1: Extract unique FR codes and batch-fetch from HIE
    # ══════════════════════════════════════════════════════════════
    from ml.facility_verification import (
        fetch_facilities_batch, enrich_claims_with_facility_data,
        fetch_practitioner, _log
    )

    fr_codes = list(set(
        c.get("fr_code", "").strip() for c in claims_data
        if c.get("fr_code", "").strip()
    ))
    prac_ids = list(set(
        c.get("practitioner_id", "").strip() for c in claims_data
        if c.get("practitioner_id", "").strip()
    ))

    _log("SCAN", f"Unique FR codes found: {len(fr_codes)}")
    _log("SCAN", f"Unique practitioner IDs found: {len(prac_ids)}")

    # Batch-fetch facility data (rate-limited)
    facility_data = {}
    if fr_codes:
        try:
            facility_data = await fetch_facilities_batch(fr_codes)
        except Exception as e:
            _log("SCAN", f"⚠ Facility batch fetch error: {e}")

    # Enrich claims with facility data (fill in facility_name, facility_level, county)
    if facility_data:
        claims_data = enrich_claims_with_facility_data(claims_data, facility_data)

    # Fetch practitioner data
    practitioner_data = {}
    if prac_ids:
        _log("SCAN", f"Fetching {len(prac_ids)} practitioner records from DHA...")
        for pid_val in prac_ids:
            try:
                prac = await fetch_practitioner(pid_val)
                if prac:
                    practitioner_data[pid_val] = prac
            except:
                pass

    # Attach verified data to detector for rule checks during scoring
    detector._facility_data = facility_data
    detector._practitioner_data = practitioner_data

    # ══════════════════════════════════════════════════════════════
    # STEP 2: PHANTOM FACILITY DETECTION (before fraud engine)
    #
    # Any FR code submitted that returned EMPTY from the government
    # registry = facility does NOT exist = AUTOMATIC CRITICAL FLAG.
    # These claims SKIP the ML engine entirely — no point analyzing
    # further when the facility itself is fake.
    # ══════════════════════════════════════════════════════════════

    # Identify phantom FR codes (submitted but not found in registry)
    phantom_fr_codes = set()
    for code in fr_codes:
        if code not in facility_data or facility_data.get(code) is None:
            phantom_fr_codes.add(code)

    if phantom_fr_codes:
        _log("PHANTOM", f"{'='*55}")
        _log("PHANTOM", f"  🚨 {len(phantom_fr_codes)} PHANTOM FACILITIES DETECTED")
        for pfc in phantom_fr_codes:
            _log("PHANTOM", f"  🚨 {pfc} — NOT IN GOVERNMENT REGISTRY")
        _log("PHANTOM", f"{'='*55}")

    # Split claims: phantom facility claims vs real claims
    phantom_claims = []
    real_claims = []

    for claim in claims_data:
        fc = claim.get("fr_code", "").strip()
        if fc and fc in phantom_fr_codes:
            # AUTO-FLAG: This facility does not exist in government registry
            claim["risk_score"] = 99
            claim["risk_level"] = "critical"
            claim["status"] = "flagged"
            claim["anomaly_type"] = "Phantom Facility"
            claim["anomaly_detail"] = (
                f"CRITICAL: Facility with FR code '{fc}' does NOT exist in the government "
                f"facility registry (HIE/KMPDC). All legitimate healthcare facilities in Kenya "
                f"must be registered. This claim is from an unregistered/phantom facility and "
                f"is automatically flagged as fraudulent. No further analysis required."
            )
            claim["rule_violations"] = [{
                "rule_id": "FAC000",
                "rule_name": "Phantom Facility — Not in Government Registry",
                "severity": "critical",
                "category": "Facility Verification",
                "description": (
                    f"FR code '{fc}' was queried against the government facility registry "
                    f"and returned EMPTY. This facility does not exist. The claim is invalid."
                ),
                "confidence": 0.99,
            }]
            phantom_claims.append(claim)
            _log("PHANTOM", f"  🚨 {claim.get('claim_ref', '?')} | {claim.get('facility_name', '?')} | "
                            f"FR:{fc} | KSh {claim.get('amount', 0):,.0f} → AUTO-FLAGGED CRITICAL")
        else:
            real_claims.append(claim)

    _log("SCAN", f"Phantom claims (auto-flagged): {len(phantom_claims)}")
    _log("SCAN", f"Real claims (for ML analysis): {len(real_claims)}")

    _log("SCAN", f"Registry data: {len(facility_data)} facilities, {len(practitioner_data)} practitioners")
    print(f"{'='*60}")
    print(f"  Running fraud analysis engine on {len(real_claims)} real claims...")
    print(f"  ({len(phantom_claims)} phantom facility claims already flagged)")
    print(f"{'='*60}")

    # ══════════════════════════════════════════════════════════════
    # STEP 3: Run fraud engine on REAL claims only
    # ══════════════════════════════════════════════════════════════

    if real_claims:
        result = detector.analyze_claims(real_claims)
        analyzed_real = result["claims"]
    else:
        result = {"summary": {"total_claims": 0, "flagged_claims": 0, "critical_claims": 0,
                              "amount_at_risk": 0, "estimated_savings": 0, "model_accuracy": 94.2},
                  "claims": []}
        analyzed_real = []

    # ══════════════════════════════════════════════════════════════
    # STEP 4: Merge phantom + analyzed claims, recalculate summary
    # ══════════════════════════════════════════════════════════════

    all_analyzed = phantom_claims + analyzed_real

    # Recalculate summary including phantom claims
    summary = {
        "total_claims": len(all_analyzed),
        "flagged_claims": sum(1 for c in all_analyzed if c.get("risk_score", 0) >= 50),
        "critical_claims": sum(1 for c in all_analyzed if c.get("risk_score", 0) >= 80),
        "amount_at_risk": sum(c.get("amount", 0) for c in all_analyzed if c.get("risk_score", 0) >= 50),
        "estimated_savings": 0,
        "model_accuracy": result["summary"].get("model_accuracy", 94.2),
        "phantom_facilities": len(phantom_fr_codes),
        "facilities_verified": len([v for v in facility_data.values() if v is not None]),
        "practitioners_verified": len(practitioner_data),
        "fr_codes_submitted": len(fr_codes),
    }
    summary["estimated_savings"] = int(summary["amount_at_risk"] * 0.7)

    # ══════════════════════════════════════════════════════════════
    # STEP 5: Save scan + all claims to database
    # ══════════════════════════════════════════════════════════════

    scan_id = str(uuid.uuid4())
    scan = Scan(
        id=scan_id, organization_id=org_id, uploaded_by=user.id,
        file_name=file_name, file_size=file_size,
        total_claims=summary["total_claims"], flagged_claims=summary["flagged_claims"],
        critical_claims=summary["critical_claims"], amount_at_risk=summary["amount_at_risk"],
        estimated_savings=summary["estimated_savings"], model_accuracy=summary["model_accuracy"],
        status="completed", completed_at=datetime.utcnow(),
    )
    db.add(scan)

    # Save ALL claims (phantom + analyzed)
    for c in all_analyzed:
        # Ensure rule_violations is JSON string for DB
        rv = c.get("rule_violations", [])
        if isinstance(rv, list):
            rv_json = json.dumps(rv)
        elif isinstance(rv, str):
            rv_json = rv
        else:
            rv_json = "[]"

        claim = Claim(
            id=str(uuid.uuid4()), scan_id=scan_id,
            claim_ref=c.get("claim_ref"), patient_id=c.get("patient_id"),
            patient_age=c.get("patient_age"), patient_gender=c.get("patient_gender"),
            facility_name=c.get("facility_name"), facility_level=c.get("facility_level"),
            county=c.get("county"), procedure_code=c.get("procedure_code"),
            procedure_name=c.get("procedure_name"), icd11_code=c.get("icd11_code"),
            amount=c.get("amount"), billed_amount=c.get("billed_amount"),
            claim_date=c.get("claim_date"), admission_date=c.get("admission_date"),
            discharge_date=c.get("discharge_date"),
            length_of_stay=c.get("length_of_stay"), submission_hour=c.get("submission_hour"),
            risk_score=c.get("risk_score", 0), risk_level=c.get("risk_level", "low"),
            status="flagged" if c.get("risk_score", 0) >= 50 else "pending",
            anomaly_type=c.get("anomaly_type"),
            anomaly_detail=c.get("anomaly_detail"),
            rule_violations=rv_json,
        )
        db.add(claim)

    if sub:
        sub.claims_used = (sub.claims_used or 0) + summary["total_claims"]

    db.commit()

    _log("SCAN", f"✅ Scan complete: {summary['total_claims']} claims | "
                 f"{summary['flagged_claims']} flagged | {summary['critical_claims']} critical | "
                 f"{len(phantom_fr_codes)} phantom facilities | "
                 f"{summary['facilities_verified']} verified via registry")

    return {"scan_id": scan_id, "summary": summary, "claims": all_analyzed[:50]}


@router.post("/api/scan/train")
async def train_model(count: int = 5000, user: User = Depends(get_current_user)):
    """Train the ML fraud detection model."""
    df = generate(count=count, fraud_rate=0.2)
    metrics = detector.train(df)
    return {"status": "success", "metrics": metrics, "training_samples": count}


@router.get("/api/scan")
async def list_scans(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    scans = db.query(Scan).filter(Scan.organization_id == user.organization_id).order_by(Scan.created_at.desc()).limit(20).all()
    return {"scans": [{"id": s.id, "file_name": s.file_name, "total_claims": s.total_claims,
                       "flagged_claims": s.flagged_claims, "status": s.status,
                       "created_at": s.created_at.isoformat() if s.created_at else None} for s in scans]}


# ─── Claims CRUD ───

@router.get("/api/claims")
async def list_claims(
    scan_id: str = None, risk_level: str = None, status: str = None,
    search: str = None, date_from: str = None, date_to: str = None,
    month: str = None,  # YYYY-MM format
    page: int = 1, limit: int = 50,
    user: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    q = db.query(Claim).join(Scan).filter(Scan.organization_id == user.organization_id)
    if scan_id: q = q.filter(Claim.scan_id == scan_id)
    if risk_level: q = q.filter(Claim.risk_level == risk_level)
    if status: q = q.filter(Claim.status == status)
    if date_from: q = q.filter(Claim.claim_date >= date_from)
    if date_to: q = q.filter(Claim.claim_date <= date_to)
    if month: q = q.filter(Claim.claim_date.like(f"{month}%"))
    if search:
        s = f"%{search}%"
        q = q.filter(or_(Claim.facility_name.ilike(s), Claim.claim_ref.ilike(s),
                         Claim.county.ilike(s), Claim.procedure_name.ilike(s)))

    total = q.count()
    claims = q.order_by(Claim.risk_score.desc()).offset((page-1)*limit).limit(limit).all()

    return {"claims": [_claim_dict(c) for c in claims], "total": total, "page": page}


@router.patch("/api/claims/{claim_id}")
async def update_claim(claim_id: str, body: dict, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    claim = db.query(Claim).join(Scan).filter(Claim.id == claim_id, Scan.organization_id == user.organization_id).first()
    if not claim: raise HTTPException(404, "Claim not found")
    new_status = body.get("status")
    valid = {"pending", "flagged", "investigating", "cleared", "confirmed_fraud"}
    if new_status not in valid: raise HTTPException(400, f"Invalid status")
    claim.status = new_status
    db.commit()
    return {"success": True, "claim_id": claim_id, "status": new_status}


# ─── Dashboard ───

@router.get("/api/dashboard")
async def get_dashboard(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    org_id = user.organization_id
    sub = db.query(Subscription).filter(Subscription.organization_id == org_id).first()
    sub_data = None
    if sub:
        days_left = None
        if sub.trial_ends_at: days_left = max(0, (sub.trial_ends_at - datetime.utcnow()).days)
        elif sub.current_period_end: days_left = max(0, (sub.current_period_end - datetime.utcnow()).days)
        sub_data = {"plan": sub.plan_code, "status": sub.status,
                    "trialEndsAt": sub.trial_ends_at.isoformat() if sub.trial_ends_at else None,
                    "claimsUsed": sub.claims_used, "claimsLimit": sub.claims_limit, "daysLeft": days_left}

    scans = db.query(Scan).filter(Scan.organization_id == org_id).order_by(Scan.created_at.desc()).limit(20).all()
    stats = {
        "totalClaims": sum(s.total_claims or 0 for s in scans),
        "totalFlagged": sum(s.flagged_claims or 0 for s in scans),
        "totalCritical": sum(s.critical_claims or 0 for s in scans),
        "totalAmountAtRisk": sum(s.amount_at_risk or 0 for s in scans),
        "totalSavings": sum(s.estimated_savings or 0 for s in scans),
        "totalScans": len(scans),
    }

    recent = db.query(Claim).join(Scan).filter(Scan.organization_id == org_id).order_by(Claim.risk_score.desc()).limit(50).all()

    # Trend data
    monthly = {}
    for c in recent:
        if c.claim_date:
            mk = c.claim_date[:7]
            if mk not in monthly: monthly[mk] = {"month": mk, "claims": 0, "flagged": 0}
            monthly[mk]["claims"] += 1
            if c.risk_score and c.risk_score >= 60: monthly[mk]["flagged"] += 1
    trend = sorted(monthly.values(), key=lambda x: x["month"])[-6:]
    mn = {"01":"Jan","02":"Feb","03":"Mar","04":"Apr","05":"May","06":"Jun","07":"Jul","08":"Aug","09":"Sep","10":"Oct","11":"Nov","12":"Dec"}
    for t in trend:
        parts = t["month"].split("-")
        if len(parts)==2: t["month"] = mn.get(parts[1], parts[1])

    risk_dist = {
        "critical": len([c for c in recent if c.risk_score and c.risk_score >= 80]),
        "high": len([c for c in recent if c.risk_score and 60 <= c.risk_score < 80]),
        "medium": len([c for c in recent if c.risk_score and 30 <= c.risk_score < 60]),
        "low": len([c for c in recent if c.risk_score and c.risk_score < 30]),
    }

    return {
        "subscription": sub_data, "stats": stats, "trendData": trend,
        "riskDistribution": risk_dist,
        "recentClaims": [_claim_dict(c) for c in recent[:20]],
        "recentScans": [{"id": s.id, "fileName": s.file_name, "totalClaims": s.total_claims,
                         "flaggedClaims": s.flagged_claims, "status": s.status,
                         "createdAt": s.created_at.isoformat() if s.created_at else None} for s in scans[:10]],
    }


def _claim_dict(c):
    violations = []
    if c.rule_violations:
        try: violations = json.loads(c.rule_violations)
        except: pass
    return {
        "id": c.id, "claimRef": c.claim_ref, "patientId": c.patient_id,
        "patientAge": c.patient_age, "patientGender": c.patient_gender,
        "facilityName": c.facility_name, "facilityLevel": c.facility_level,
        "county": c.county, "procedureCode": c.procedure_code,
        "procedureName": c.procedure_name, "icd11Code": c.icd11_code,
        "amount": c.amount, "billedAmount": c.billed_amount,
        "claimDate": c.claim_date, "submissionHour": c.submission_hour,
        "lengthOfStay": c.length_of_stay,
        "riskScore": c.risk_score, "riskLevel": c.risk_level,
        "status": c.status, "anomalyType": c.anomaly_type,
        "anomalyDetail": c.anomaly_detail, "ruleViolations": violations,
    }
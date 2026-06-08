"""
ClaimShield AI — Integration Service
Handles: API config for third-party integrations, webhook dispatch,
         credential management, and claims Excel export.
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from datetime import datetime
import uuid
import secrets
import base64
import json
import io
import httpx

from shared.models.database import get_db
from shared.models.models import (
    User, Scan, Claim, IntegrationConfig, WebhookLog
)
from shared.utils.auth import get_current_user, require_org_admin

router = APIRouter(prefix="/api/integration", tags=["Integration Service"])


# ─── Integration Config CRUD ───

@router.get("/config")
async def get_integration_config(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Get the organization's integration configuration."""
    if not user.organization_id:
        raise HTTPException(400, "No organization")

    config = db.query(IntegrationConfig).filter(
        IntegrationConfig.organization_id == user.organization_id
    ).first()

    if not config:
        return {
            "is_enabled": False,
            "client_id": None,
            "client_secret": None,
            "claim_update_url": None,
            "claim_update_method": "POST",
            "auth_type": "basic",
            "custom_headers": None,
        }

    return {
        "id": config.id,
        "is_enabled": config.is_enabled,
        "client_id": config.client_id,
        "client_secret": config.client_secret,
        "claim_update_url": config.claim_update_url,
        "claim_update_method": config.claim_update_method,
        "auth_type": config.auth_type,
        "custom_headers": config.custom_headers,
    }


@router.post("/config")
async def save_integration_config(
    data: dict,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
):
    """Create or update integration config. Auto-generates client_id/secret on first enable."""
    if not user.organization_id:
        raise HTTPException(400, "No organization")

    config = db.query(IntegrationConfig).filter(
        IntegrationConfig.organization_id == user.organization_id
    ).first()

    if not config:
        config = IntegrationConfig(
            id=str(uuid.uuid4()),
            organization_id=user.organization_id,
            client_id=f"cs_{secrets.token_hex(16)}",
            client_secret=f"cs_secret_{secrets.token_hex(24)}",
        )
        db.add(config)

    # Update fields
    if "is_enabled" in data:
        config.is_enabled = data["is_enabled"]
    if "claim_update_url" in data:
        config.claim_update_url = data["claim_update_url"]
    if "claim_update_method" in data:
        config.claim_update_method = data["claim_update_method"]
    if "auth_type" in data:
        config.auth_type = data["auth_type"]
    if "custom_headers" in data:
        config.custom_headers = data["custom_headers"]

    db.commit()
    db.refresh(config)

    return {
        "success": True,
        "config": {
            "id": config.id,
            "is_enabled": config.is_enabled,
            "client_id": config.client_id,
            "client_secret": config.client_secret,
            "claim_update_url": config.claim_update_url,
            "claim_update_method": config.claim_update_method,
            "auth_type": config.auth_type,
            "custom_headers": config.custom_headers,
        }
    }


@router.post("/config/regenerate-credentials")
async def regenerate_credentials(
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
):
    """Regenerate client_id and client_secret."""
    config = db.query(IntegrationConfig).filter(
        IntegrationConfig.organization_id == user.organization_id
    ).first()
    if not config:
        raise HTTPException(404, "No integration config found. Save config first.")

    config.client_id = f"cs_{secrets.token_hex(16)}"
    config.client_secret = f"cs_secret_{secrets.token_hex(24)}"
    db.commit()

    return {
        "success": True,
        "client_id": config.client_id,
        "client_secret": config.client_secret,
    }


# ─── Webhook Dispatch ───

@router.post("/dispatch")
async def dispatch_webhook(
    data: dict,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Dispatch a claim status update to the org's configured API.
    Called by the frontend when Investigate/FalsePositive/ConfirmFraud is clicked.

    Body: { claim_id, status, claim_ref, facility_name, amount, risk_score, ... }
    """
    if not user.organization_id:
        raise HTTPException(400, "No organization")

    claim_id = data.get("claim_id")
    new_status = data.get("status")

    if not claim_id or not new_status:
        raise HTTPException(400, "claim_id and status required")

    # Update claim in our DB
    claim = db.query(Claim).join(Scan).filter(
        Claim.id == claim_id,
        Scan.organization_id == user.organization_id
    ).first()

    if not claim:
        raise HTTPException(404, "Claim not found")

    claim.status = new_status
    db.commit()

    # Check if integration is enabled
    config = db.query(IntegrationConfig).filter(
        IntegrationConfig.organization_id == user.organization_id,
        IntegrationConfig.is_enabled == True,
    ).first()

    webhook_result = None

    if config and config.claim_update_url:
        # Build webhook payload
        payload = {
            "event": "claim_status_updated",
            "timestamp": datetime.utcnow().isoformat(),
            "data": {
                "claim_id": claim.id,
                "claim_ref": claim.claim_ref,
                "status": new_status,
                "previous_status": data.get("previous_status"),
                "patient_id": claim.patient_id,
                "facility_name": claim.facility_name,
                "procedure_code": claim.procedure_code,
                "procedure_name": claim.procedure_name,
                "amount": claim.amount,
                "risk_score": claim.risk_score,
                "risk_level": claim.risk_level,
                "anomaly_type": claim.anomaly_type,
                "anomaly_detail": claim.anomaly_detail,
                "updated_by": user.email,
            }
        }

        # Build headers
        headers = {"Content-Type": "application/json"}

        if config.auth_type == "basic":
            creds = base64.b64encode(
                f"{config.client_id}:{config.client_secret}".encode()
            ).decode()
            headers["Authorization"] = f"Basic {creds}"
        elif config.auth_type == "bearer":
            headers["Authorization"] = f"Bearer {config.client_secret}"
        elif config.auth_type == "api_key":
            headers["X-API-Key"] = config.client_secret

        # Add custom headers
        if config.custom_headers and isinstance(config.custom_headers, dict):
            headers.update(config.custom_headers)

        # Send webhook
        log = WebhookLog(
            id=str(uuid.uuid4()),
            organization_id=user.organization_id,
            claim_id=claim_id,
            url=config.claim_update_url,
            method=config.claim_update_method,
            request_body=json.dumps(payload),
        )

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                method = config.claim_update_method.upper()
                if method == "POST":
                    resp = await client.post(config.claim_update_url, json=payload, headers=headers)
                elif method == "PUT":
                    resp = await client.put(config.claim_update_url, json=payload, headers=headers)
                elif method == "PATCH":
                    resp = await client.patch(config.claim_update_url, json=payload, headers=headers)
                else:
                    resp = await client.post(config.claim_update_url, json=payload, headers=headers)

                log.response_status = resp.status_code
                log.response_body = resp.text[:2000]
                log.success = 200 <= resp.status_code < 300

                webhook_result = {
                    "sent": True,
                    "url": config.claim_update_url,
                    "method": method,
                    "response_status": resp.status_code,
                    "success": log.success,
                }

        except Exception as e:
            log.success = False
            log.error_message = str(e)[:500]
            webhook_result = {
                "sent": True,
                "url": config.claim_update_url,
                "success": False,
                "error": str(e),
            }

        db.add(log)
        db.commit()

    return {
        "success": True,
        "claim_id": claim_id,
        "status": new_status,
        "integration_enabled": config is not None and config.is_enabled if config else False,
        "webhook": webhook_result,
    }


# ─── Webhook Logs ───

@router.get("/logs")
async def get_webhook_logs(
    page: int = 1, limit: int = 20,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """View webhook dispatch history."""
    logs = db.query(WebhookLog).filter(
        WebhookLog.organization_id == user.organization_id
    ).order_by(WebhookLog.created_at.desc()).offset((page-1)*limit).limit(limit).all()

    return {
        "logs": [
            {
                "id": l.id, "claim_id": l.claim_id, "url": l.url,
                "method": l.method, "response_status": l.response_status,
                "success": l.success, "error_message": l.error_message,
                "created_at": l.created_at.isoformat() if l.created_at else None,
            }
            for l in logs
        ]
    }


# ─── Excel Export ───

@router.get("/export/claims")
async def export_claims_excel(
    scan_id: str = Query(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Download claims as Excel file."""
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side

    q = db.query(Claim).join(Scan).filter(Scan.organization_id == user.organization_id)
    if scan_id:
        q = q.filter(Claim.scan_id == scan_id)
    claims = q.order_by(Claim.risk_score.desc()).limit(5000).all()

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Claims Report"

    # Header style
    header_font = Font(bold=True, color="FFFFFF", size=11)
    header_fill = PatternFill(start_color="0C1220", end_color="0C1220", fill_type="solid")
    thin_border = Border(
        left=Side(style="thin", color="333333"),
        right=Side(style="thin", color="333333"),
        top=Side(style="thin", color="333333"),
        bottom=Side(style="thin", color="333333"),
    )

    # Risk level colors
    risk_fills = {
        "critical": PatternFill(start_color="FF3B5C", end_color="FF3B5C", fill_type="solid"),
        "high": PatternFill(start_color="FFB020", end_color="FFB020", fill_type="solid"),
        "medium": PatternFill(start_color="FFD060", end_color="FFD060", fill_type="solid"),
        "low": PatternFill(start_color="00E68A", end_color="00E68A", fill_type="solid"),
    }

    headers = [
        "Claim Ref", "Patient ID", "Age", "Gender",
        "Facility", "Level", "County",
        "Procedure Code", "Procedure Name", "ICD-11",
        "Amount (KSh)", "Claim Date", "LOS (Days)",
        "Risk Score", "Risk Level", "Status",
        "Anomaly Type", "Anomaly Detail",
    ]

    for col, header in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=header)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center")
        cell.border = thin_border

    for i, c in enumerate(claims, 2):
        row_data = [
            c.claim_ref, c.patient_id, c.patient_age, c.patient_gender,
            c.facility_name, c.facility_level, c.county,
            c.procedure_code, c.procedure_name, c.icd11_code,
            c.amount, c.claim_date, c.length_of_stay,
            c.risk_score, c.risk_level, c.status,
            c.anomaly_type, c.anomaly_detail,
        ]
        for col, val in enumerate(row_data, 1):
            cell = ws.cell(row=i, column=col, value=val)
            cell.border = thin_border
            # Color risk level cell
            if col == 15:  # risk_level column
                fill = risk_fills.get(str(val), None)
                if fill:
                    cell.fill = fill
                    cell.font = Font(bold=True, color="FFFFFF" if val in ("critical", "low") else "000000")

    # Auto-width columns
    for col in range(1, len(headers) + 1):
        max_len = max(len(str(ws.cell(row=r, column=col).value or "")) for r in range(1, min(len(claims) + 2, 100)))
        ws.column_dimensions[openpyxl.utils.get_column_letter(col)].width = min(max_len + 4, 40)

    # Freeze header row
    ws.freeze_panes = "A2"

    # Save to buffer
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)

    filename = f"claimshield_claims_{datetime.utcnow().strftime('%Y%m%d_%H%M')}.xlsx"

    return StreamingResponse(
        buf,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ─── Bulk Dispatch ───

@router.post("/bulk-dispatch")
async def bulk_dispatch(
    data: dict,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Bulk update claim statuses and dispatch to configured API.
    Body: { claim_ids: [...], status: "investigating"|"cleared"|"confirmed_fraud" }
    OR:   { filter: "flagged"|"critical"|"all", status: "investigating" }
    """
    if not user.organization_id:
        raise HTTPException(400, "No organization")

    new_status = data.get("status")
    if new_status not in ("investigating", "cleared", "confirmed_fraud"):
        raise HTTPException(400, "Invalid status")

    claim_ids = data.get("claim_ids", [])
    filter_type = data.get("filter")

    # If filter is provided instead of IDs, fetch matching claims
    if filter_type and not claim_ids:
        q = db.query(Claim).join(Scan).filter(Scan.organization_id == user.organization_id)
        if filter_type == "flagged":
            q = q.filter(Claim.status == "flagged")
        elif filter_type == "critical":
            q = q.filter(Claim.risk_level == "critical")
        elif filter_type == "investigating":
            q = q.filter(Claim.status == "investigating")
        elif filter_type == "all":
            pass  # All claims
        else:
            raise HTTPException(400, f"Invalid filter: {filter_type}")
        claims = q.all()
        claim_ids = [c.id for c in claims]

    if not claim_ids:
        raise HTTPException(400, "No claims to update")

    # Update all claims
    updated = 0
    for cid in claim_ids:
        claim = db.query(Claim).join(Scan).filter(
            Claim.id == cid, Scan.organization_id == user.organization_id
        ).first()
        if claim:
            claim.status = new_status
            updated += 1

    db.commit()

    # Check if integration is enabled for webhook dispatch
    config = db.query(IntegrationConfig).filter(
        IntegrationConfig.organization_id == user.organization_id,
        IntegrationConfig.is_enabled == True,
    ).first()

    webhook_results = []
    if config and config.claim_update_url:
        headers = {"Content-Type": "application/json"}
        if config.auth_type == "basic":
            creds = base64.b64encode(f"{config.client_id}:{config.client_secret}".encode()).decode()
            headers["Authorization"] = f"Basic {creds}"
        elif config.auth_type == "bearer":
            headers["Authorization"] = f"Bearer {config.client_secret}"
        elif config.auth_type == "api_key":
            headers["X-API-Key"] = config.client_secret

        if config.custom_headers and isinstance(config.custom_headers, dict):
            headers.update(config.custom_headers)

        # Send bulk payload to configured API
        bulk_payload = {
            "event": "bulk_claim_status_update",
            "timestamp": datetime.utcnow().isoformat(),
            "total_claims": updated,
            "new_status": new_status,
            "claim_ids": claim_ids[:500],  # Cap at 500 to avoid huge payloads
            "updated_by": user.email,
        }

        log = WebhookLog(
            id=str(uuid.uuid4()),
            organization_id=user.organization_id,
            claim_id=f"BULK-{updated}",
            url=config.claim_update_url,
            method=config.claim_update_method,
            request_body=json.dumps(bulk_payload),
        )

        try:
            async with httpx.AsyncClient(timeout=30.0, verify=False) as client:
                method = config.claim_update_method.upper()
                if method == "PUT":
                    resp = await client.put(config.claim_update_url, json=bulk_payload, headers=headers)
                elif method == "PATCH":
                    resp = await client.patch(config.claim_update_url, json=bulk_payload, headers=headers)
                else:
                    resp = await client.post(config.claim_update_url, json=bulk_payload, headers=headers)

                log.response_status = resp.status_code
                log.response_body = resp.text[:2000]
                log.success = 200 <= resp.status_code < 300
                webhook_results.append({"sent": True, "status": resp.status_code, "success": log.success})
        except Exception as e:
            log.success = False
            log.error_message = str(e)[:500]
            webhook_results.append({"sent": True, "success": False, "error": str(e)})

        db.add(log)
        db.commit()

    return {
        "success": True,
        "updated": updated,
        "status": new_status,
        "integration_sent": len(webhook_results) > 0,
        "webhook": webhook_results[0] if webhook_results else None,
    }

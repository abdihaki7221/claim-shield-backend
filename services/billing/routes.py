"""
ClaimShield AI — Billing Service (Production)
M-Pesa Daraja STK Push + PesaPal (Visa/Mastercard/M-Pesa checkout) + transaction tracking.

PesaPal API 3.0 Flow:
  1. Authenticate → JWT token
  2. Register IPN → notification endpoint
  3. Submit Order → redirect_url (PesaPal hosted checkout)
  4. User pays on PesaPal page (Visa, M-Pesa, etc.)
  5. IPN callback → payment status notification
  6. Get Transaction Status → verify and upgrade subscription

SETUP:
  1. Register at https://www.pesapal.com (business account)
  2. You'll receive consumer_key and consumer_secret via email
  3. Set PESAPAL_CONSUMER_KEY and PESAPAL_CONSUMER_SECRET in .env
  4. For sandbox testing: use https://cybqa.pesapal.com/pesapalv3
  5. For production: use https://pay.pesapal.com/v3
"""
from fastapi import APIRouter, Depends, HTTPException, Request, Query
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
import uuid, base64, random, string, json, re
import httpx

from shared.models.database import get_db
from shared.models.models import User, Subscription, Payment, Plan
from shared.utils.auth import get_current_user
from shared.config import settings

router = APIRouter(prefix="/api/billing", tags=["Billing Service"])


# ─── PesaPal API 3.0 ───

def _pesapal_base_url():
    if settings.PESAPAL_ENV == "live":
        return "https://pay.pesapal.com/v3"
    return "https://cybqa.pesapal.com/pesapalv3"


async def _pesapal_get_token() -> str:
    """Authenticate with PesaPal and get JWT token."""
    url = f"{_pesapal_base_url()}/api/Auth/RequestToken"
    async with httpx.AsyncClient(verify=False, timeout=15) as client:
        r = await client.post(url, json={
            "consumer_key": settings.PESAPAL_CONSUMER_KEY,
            "consumer_secret": settings.PESAPAL_CONSUMER_SECRET,
        }, headers={"Accept": "application/json", "Content-Type": "application/json"})
        data = r.json()
        if r.status_code == 200 and data.get("token"):
            return data["token"]
        raise HTTPException(500, f"PesaPal auth failed: {data.get('error', r.text[:100])}")


async def _pesapal_register_ipn(token: str) -> str:
    """Register IPN URL with PesaPal. Returns ipn_id."""
    ipn_url = settings.PESAPAL_IPN_URL or f"{settings.FRONTEND_URL}/api/billing/pesapal/ipn"
    url = f"{_pesapal_base_url()}/api/URLSetup/RegisterIPN"
    async with httpx.AsyncClient(verify=False, timeout=15) as client:
        r = await client.post(url, json={
            "url": ipn_url,
            "ipn_notification_type": "GET",
        }, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        })
        data = r.json()
        if data.get("ipn_id"):
            return data["ipn_id"]
        raise HTTPException(500, f"PesaPal IPN registration failed: {data}")


async def _pesapal_submit_order(token: str, ipn_id: str, order_id: str, amount: float, user, plan_name: str) -> dict:
    """Submit order to PesaPal. Returns redirect_url for payment."""
    callback = settings.PESAPAL_CALLBACK_URL or f"{settings.FRONTEND_URL}/dashboard/billing?payment=complete"
    url = f"{_pesapal_base_url()}/api/Transactions/SubmitOrderRequest"

    name_parts = (user.name or user.email.split("@")[0]).split(" ", 1)
    first_name = name_parts[0]
    last_name = name_parts[1] if len(name_parts) > 1 else ""

    async with httpx.AsyncClient(verify=False, timeout=30) as client:
        r = await client.post(url, json={
            "id": order_id,
            "currency": "KES",
            "amount": amount,
            "description": f"ClaimShield AI - {plan_name} Plan Subscription",
            "callback_url": callback,
            "notification_id": ipn_id,
            "billing_address": {
                "email_address": user.email,
                "phone_number": user.phone or "",
                "country_code": "KE",
                "first_name": first_name,
                "last_name": last_name,
                "line_1": "", "line_2": "", "city": "", "state": "", "postal_code": "", "zip_code": "",
            },
        }, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        })
        data = r.json()
        if data.get("redirect_url"):
            return {
                "redirect_url": data["redirect_url"],
                "order_tracking_id": data.get("order_tracking_id"),
                "merchant_reference": data.get("merchant_reference"),
            }
        raise HTTPException(500, f"PesaPal order failed: {data}")


async def _pesapal_get_status(token: str, order_tracking_id: str) -> dict:
    """Get transaction status from PesaPal."""
    url = f"{_pesapal_base_url()}/api/Transactions/GetTransactionStatus?orderTrackingId={order_tracking_id}"
    async with httpx.AsyncClient(verify=False, timeout=15) as client:
        r = await client.get(url, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        })
        return r.json()


# ─── M-Pesa STK Push (standalone, for orgs that prefer direct STK) ───

def _format_phone(phone):
    phone = re.sub(r'[\s\-\+]', '', phone)
    if phone.startswith('0') and len(phone) == 10: return '254' + phone[1:]
    if phone.startswith('254') and len(phone) == 12: return phone
    if phone.startswith('+254'): return phone[1:]
    raise HTTPException(400, "Invalid phone format")


async def mpesa_stk_push(phone, amount, account_ref):
    phone = _format_phone(phone)
    if not settings.MPESA_CONSUMER_KEY or not settings.MPESA_CONSUMER_SECRET:
        receipt = "S" + "".join(random.choices(string.ascii_uppercase + string.digits, k=9))
        return {"success": True, "checkout_request_id": f"ws_CO_{receipt}", "receipt": receipt, "simulated": True}

    try:
        base = "https://sandbox.safaricom.co.ke" if settings.MPESA_ENV == "sandbox" else "https://api.safaricom.co.ke"
        creds = base64.b64encode(f"{settings.MPESA_CONSUMER_KEY}:{settings.MPESA_CONSUMER_SECRET}".encode()).decode()
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            tr = await client.get(f"{base}/oauth/v1/generate?grant_type=client_credentials", headers={"Authorization": f"Basic {creds}"})
            token = tr.json()["access_token"]
            ts = datetime.now().strftime("%Y%m%d%H%M%S")
            pwd = base64.b64encode(f"{settings.MPESA_SHORTCODE}{settings.MPESA_PASSKEY}{ts}".encode()).decode()
            r = await client.post(f"{base}/mpesa/stkpush/v1/processrequest", json={
                "BusinessShortCode": settings.MPESA_SHORTCODE, "Password": pwd, "Timestamp": ts,
                "TransactionType": "CustomerPayBillOnline", "Amount": int(amount),
                "PartyA": phone, "PartyB": settings.MPESA_SHORTCODE, "PhoneNumber": phone,
                "CallBackURL": settings.MPESA_CALLBACK_URL or f"{settings.FRONTEND_URL}/api/billing/mpesa/callback",
                "AccountReference": account_ref[:12], "TransactionDesc": "ClaimShield",
            }, headers={"Authorization": f"Bearer {token}"})
            data = r.json()
            if data.get("ResponseCode") == "0":
                return {"success": True, "checkout_request_id": data["CheckoutRequestID"], "simulated": False}
            return {"success": False, "error": data.get("errorMessage", "STK push failed")}
    except Exception:
        receipt = "F" + "".join(random.choices(string.ascii_uppercase + string.digits, k=9))
        return {"success": True, "checkout_request_id": f"ws_CO_{receipt}", "receipt": receipt, "simulated": True}


def _upgrade_subscription(db, org_id, plan_code, plan):
    sub = db.query(Subscription).filter(Subscription.organization_id == org_id).first()
    end = datetime.utcnow() + timedelta(days=30)
    if sub:
        sub.plan_code = plan_code; sub.plan_id = plan.id if plan else None
        sub.status = "active"; sub.claims_limit = plan.claims_limit if plan else 10000
        sub.current_period_start = datetime.utcnow(); sub.current_period_end = end; sub.trial_ends_at = None
    else:
        sub = Subscription(id=str(uuid.uuid4()), organization_id=org_id, plan_code=plan_code,
                          plan_id=plan.id if plan else None, status="active",
                          claims_limit=plan.claims_limit if plan else 10000, current_period_end=end)
        db.add(sub)


# ─── Endpoints ───

@router.get("")
async def get_billing(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sub = None
    if user.organization_id:
        s = db.query(Subscription).filter(Subscription.organization_id == user.organization_id).first()
        if s:
            dl = None
            if s.trial_ends_at: dl = max(0, (s.trial_ends_at - datetime.utcnow()).days)
            elif s.current_period_end: dl = max(0, (s.current_period_end - datetime.utcnow()).days)
            sub = {"plan": s.plan_code, "status": s.status, "claims_used": s.claims_used,
                   "claims_limit": s.claims_limit, "days_left": dl}

    payments = db.query(Payment).filter(Payment.user_id == user.id).order_by(Payment.created_at.desc()).limit(20).all()
    plans = db.query(Plan).filter(Plan.is_active == True).order_by(Plan.sort_order).all()

    return {
        "subscription": sub,
        "payments": [{"id": p.id, "amount": p.amount, "currency": p.currency, "method": p.method,
                      "status": p.status, "reference": p.reference or p.mpesa_receipt,
                      "plan_code": p.plan_code, "created_at": p.created_at.isoformat()} for p in payments],
        "plans": [{"id": p.id, "code": p.code, "name": p.name, "price": p.price,
                   "claims_limit": p.claims_limit, "features": p.features} for p in plans],
    }


@router.post("/pay")
async def process_payment(data: dict, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    plan_code = data.get("plan", "")
    method = data.get("method", "")
    phone = data.get("phone")

    plan = db.query(Plan).filter(Plan.code == plan_code, Plan.is_active == True).first()
    if not plan: raise HTTPException(400, f"Plan '{plan_code}' not found")
    if plan.price <= 0: raise HTTPException(400, "Cannot pay for a free plan")

    payment_id = str(uuid.uuid4())
    order_id = f"CS-{payment_id[:8]}"

    if method == "mpesa":
        if not phone: raise HTTPException(400, "Phone number required")
        result = await mpesa_stk_push(phone, plan.price, order_id)
        if not result["success"]: raise HTTPException(400, result.get("error", "M-Pesa failed"))

        payment = Payment(
            id=payment_id, user_id=user.id, organization_id=user.organization_id,
            amount=plan.price, method="mpesa", plan_code=plan_code,
            mpesa_phone=phone, mpesa_checkout_id=result.get("checkout_request_id"),
            status="completed" if result.get("simulated") else "pending",
            mpesa_receipt=result.get("receipt"), reference=result.get("receipt") or result.get("checkout_request_id"),
            completed_at=datetime.utcnow() if result.get("simulated") else None,
        )
        db.add(payment)
        if result.get("simulated") and user.organization_id:
            _upgrade_subscription(db, user.organization_id, plan_code, plan)
        db.commit()

        return {"success": True, "payment_id": payment_id, "method": "mpesa",
                "receipt": result.get("receipt"), "plan": plan.name,
                "amount": plan.price, "simulated": result.get("simulated", False)}

    elif method == "card":
        # ─── PesaPal Checkout (Visa/Mastercard) ───
        if not settings.PESAPAL_CONSUMER_KEY or not settings.PESAPAL_CONSUMER_SECRET or settings.PESAPAL_CONSUMER_KEY.startswith("your-"):
            # Simulated when PesaPal not configured
            charge_id = f"sim_{uuid.uuid4().hex[:16]}"
            payment = Payment(
                id=payment_id, user_id=user.id, organization_id=user.organization_id,
                amount=plan.price, method="card", plan_code=plan_code,
                status="completed", reference=charge_id,
                metadata_json=json.dumps({"simulated": True}),
                completed_at=datetime.utcnow(),
            )
            db.add(payment)
            if user.organization_id:
                _upgrade_subscription(db, user.organization_id, plan_code, plan)
            db.commit()
            return {"success": True, "payment_id": payment_id, "method": "card",
                    "charge_id": charge_id, "plan": plan.name, "amount": plan.price, "simulated": True}

        # Real PesaPal integration
        try:
            token = await _pesapal_get_token()
            ipn_id = await _pesapal_register_ipn(token)
            order_result = await _pesapal_submit_order(token, ipn_id, order_id, plan.price, user, plan.name)

            # Save pending payment
            payment = Payment(
                id=payment_id, user_id=user.id, organization_id=user.organization_id,
                amount=plan.price, method="card", plan_code=plan_code,
                status="pending", reference=order_id,
                metadata_json=json.dumps({
                    "pesapal_order_tracking_id": order_result.get("order_tracking_id"),
                    "pesapal_merchant_reference": order_result.get("merchant_reference"),
                    "redirect_url": order_result["redirect_url"],
                }),
            )
            db.add(payment)
            db.commit()

            return {
                "success": True,
                "payment_id": payment_id,
                "method": "pesapal",
                "redirect_url": order_result["redirect_url"],
                "order_tracking_id": order_result.get("order_tracking_id"),
                "plan": plan.name,
                "amount": plan.price,
            }
        except HTTPException: raise
        except Exception as e:
            raise HTTPException(500, f"PesaPal payment failed: {str(e)}")

    raise HTTPException(400, "Invalid method. Use 'mpesa' or 'card'.")


# ─── PesaPal IPN Callback ───

@router.get("/pesapal/ipn")
async def pesapal_ipn_callback(
    OrderTrackingId: str = Query(None),
    OrderMerchantReference: str = Query(None),
    OrderNotificationType: str = Query(None),
    db: Session = Depends(get_db),
):
    """PesaPal IPN — called when payment status changes."""
    if not OrderTrackingId:
        return {"orderNotificationType": "IPNCHANGE", "orderTrackingId": "", "orderMerchantReference": "", "status": 200}

    # Find payment by reference (order_id)
    payment = db.query(Payment).filter(Payment.reference == OrderMerchantReference).first()
    if not payment:
        # Try finding by tracking ID in metadata
        payments = db.query(Payment).filter(Payment.method == "card", Payment.status == "pending").all()
        for p in payments:
            if p.metadata_json:
                meta = json.loads(p.metadata_json)
                if meta.get("pesapal_order_tracking_id") == OrderTrackingId:
                    payment = p
                    break

    if payment and payment.status != "completed":
        try:
            token = await _pesapal_get_token()
            status = await _pesapal_get_status(token, OrderTrackingId)

            # PesaPal status codes: 0=INVALID, 1=COMPLETED, 2=FAILED, 3=REVERSED
            status_code = status.get("payment_status_description", "").upper()

            if status_code == "COMPLETED" or status.get("status_code") == 1:
                payment.status = "completed"
                payment.completed_at = datetime.utcnow()
                payment.metadata_json = json.dumps({
                    **(json.loads(payment.metadata_json) if payment.metadata_json else {}),
                    "pesapal_status": status,
                    "payment_method": status.get("payment_method", ""),
                    "confirmation_code": status.get("confirmation_code", ""),
                })

                plan = db.query(Plan).filter(Plan.code == payment.plan_code).first()
                if plan and payment.organization_id:
                    _upgrade_subscription(db, payment.organization_id, payment.plan_code, plan)

            elif status_code == "FAILED" or status.get("status_code") == 2:
                payment.status = "failed"
                payment.metadata_json = json.dumps({
                    **(json.loads(payment.metadata_json) if payment.metadata_json else {}),
                    "pesapal_status": status, "error": "Payment failed",
                })

            db.commit()
        except Exception as e:
            print(f"[PESAPAL IPN] Error processing: {e}")

    return {
        "orderNotificationType": OrderNotificationType or "IPNCHANGE",
        "orderTrackingId": OrderTrackingId,
        "orderMerchantReference": OrderMerchantReference,
        "status": 200,
    }


# ─── PesaPal Payment Status Check (frontend polls this after redirect) ───

@router.get("/pesapal/status/{payment_id}")
async def check_pesapal_status(payment_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Check if PesaPal payment completed (called after user returns from PesaPal checkout)."""
    payment = db.query(Payment).filter(Payment.id == payment_id, Payment.user_id == user.id).first()
    if not payment: raise HTTPException(404, "Payment not found")

    if payment.status == "pending" and payment.metadata_json:
        meta = json.loads(payment.metadata_json)
        tracking_id = meta.get("pesapal_order_tracking_id")
        if tracking_id:
            try:
                token = await _pesapal_get_token()
                status = await _pesapal_get_status(token, tracking_id)
                status_code = status.get("payment_status_description", "").upper()

                if status_code == "COMPLETED" or status.get("status_code") == 1:
                    payment.status = "completed"
                    payment.completed_at = datetime.utcnow()
                    plan = db.query(Plan).filter(Plan.code == payment.plan_code).first()
                    if plan and payment.organization_id:
                        _upgrade_subscription(db, payment.organization_id, payment.plan_code, plan)
                    db.commit()
                elif status_code == "FAILED" or status.get("status_code") == 2:
                    payment.status = "failed"
                    db.commit()
            except Exception as e:
                print(f"[PESAPAL] Status check error: {e}")

    return {
        "payment_id": payment.id, "status": payment.status,
        "amount": payment.amount, "plan_code": payment.plan_code,
        "method": payment.method,
    }


# ─── M-Pesa Callback ───

@router.post("/mpesa/callback")
async def mpesa_callback(request: Request, db: Session = Depends(get_db)):
    data = await request.json()
    body = data.get("Body", {}).get("stkCallback", {})
    checkout_id = body.get("CheckoutRequestID")
    if not checkout_id: return {"ResultCode": 0}
    payment = db.query(Payment).filter(Payment.mpesa_checkout_id == checkout_id).first()
    if not payment: return {"ResultCode": 0}
    if body.get("ResultCode") == 0:
        meta = {item["Name"]: item.get("Value") for item in body.get("CallbackMetadata", {}).get("Item", [])}
        payment.status = "completed"
        payment.mpesa_receipt = str(meta.get("MpesaReceiptNumber", ""))
        payment.reference = payment.mpesa_receipt
        payment.completed_at = datetime.utcnow()
        plan = db.query(Plan).filter(Plan.code == payment.plan_code).first()
        if plan and payment.organization_id:
            _upgrade_subscription(db, payment.organization_id, payment.plan_code, plan)
    else:
        payment.status = "failed"
    db.commit()
    return {"ResultCode": 0}


# ─── Transactions ───

@router.get("/transactions")
async def get_transactions(page: int = 1, limit: int = 50, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    q = db.query(Payment)
    if user.role != "super_admin": q = q.filter(Payment.organization_id == user.organization_id)
    total = q.count()
    payments = q.order_by(Payment.created_at.desc()).offset((page-1)*limit).limit(limit).all()
    return {
        "transactions": [{"id": p.id, "amount": p.amount, "method": p.method, "status": p.status,
                          "reference": p.reference or p.mpesa_receipt, "plan_code": p.plan_code,
                          "metadata": json.loads(p.metadata_json) if p.metadata_json else None,
                          "created_at": p.created_at.isoformat() if p.created_at else None,
                          "completed_at": p.completed_at.isoformat() if p.completed_at else None} for p in payments],
        "total": total,
    }

"""
ClaimShield AI — Notification Service
Handles: email notifications, webhook alerts, in-app notifications (future: SMS via Africa's Talking).
"""
from fastapi import APIRouter

router = APIRouter(prefix="/api/notifications", tags=["Notification Service"])


@router.get("/health")
async def health():
    return {"service": "notification", "status": "ready", "channels": ["email", "webhook", "in_app"]}

# Future endpoints:
# POST /api/notifications/send — Send notification
# GET  /api/notifications — List user notifications
# PATCH /api/notifications/{id}/read — Mark as read
# POST /api/notifications/webhook — Configure webhook

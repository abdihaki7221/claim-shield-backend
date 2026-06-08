"""
ClaimShield AI — Security Utilities
Password strength validation, rate limiting, input sanitization.
"""
import re
import time
from collections import defaultdict
from fastapi import HTTPException, Request


def validate_password_strength(password: str) -> str:
    """Enforce strong password requirements. Returns error message or empty string."""
    if len(password) < 8:
        return "Password must be at least 8 characters"
    if not re.search(r'[A-Z]', password):
        return "Password must contain at least one uppercase letter"
    if not re.search(r'[a-z]', password):
        return "Password must contain at least one lowercase letter"
    if not re.search(r'[0-9]', password):
        return "Password must contain at least one number"
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?/\\|`~]', password):
        return "Password must contain at least one special character (!@#$%^&*)"
    return ""


# Simple in-memory rate limiter
_rate_store = defaultdict(list)

def check_rate_limit(key: str, max_attempts: int = 5, window_seconds: int = 300):
    """Rate limit by key (email or IP). Max attempts per window."""
    now = time.time()
    _rate_store[key] = [t for t in _rate_store[key] if now - t < window_seconds]
    if len(_rate_store[key]) >= max_attempts:
        raise HTTPException(429, f"Too many attempts. Try again in {window_seconds // 60} minutes.")
    _rate_store[key].append(now)


def sanitize_email(email: str) -> str:
    """Sanitize and validate email format."""
    email = email.strip().lower()
    if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
        raise HTTPException(400, "Invalid email format")
    if len(email) > 255:
        raise HTTPException(400, "Email too long")
    return email

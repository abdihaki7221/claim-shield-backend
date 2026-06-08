"""
ClaimShield AI — Central Configuration
All environment variables and settings for the microservices backend.
"""
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    # ─── Database (Neon PostgreSQL) ───
    DATABASE_URL: str = "postgresql://user:pass@host/dbname?sslmode=require"
    DATABASE_ECHO: bool = False

    # ─── JWT Auth ───
    SECRET_KEY: str = "claimshield-production-secret-change-this"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 10080  # 7 days
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30

    # ─── Google OAuth ───
    GOOGLE_CLIENT_ID: str = ""
    GOOGLE_CLIENT_SECRET: str = ""

    # ─── Frontend ───
    FRONTEND_URL: str = "http://localhost:3000"
    ALLOWED_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"

    # ─── M-Pesa Daraja ───
    MPESA_CONSUMER_KEY: str = ""
    MPESA_CONSUMER_SECRET: str = ""
    MPESA_PASSKEY: str = "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919"
    MPESA_SHORTCODE: str = "174379"
    MPESA_CALLBACK_URL: str = ""
    MPESA_ENV: str = "sandbox"

    # ─── Admin ───
    ADMIN_EMAIL: str = "abdihakimomar2017@gmail.com"
    ADMIN_PASSWORD: str = "Hash1556-@"

    # ─── Notification ───
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    FROM_EMAIL: str = "noreply@claimshield.co.ke"

    # ─── Anthropic ───
    ANTHROPIC_API_KEY: str = ""

    # ─── PesaPal API 3.0 ───
    PESAPAL_CONSUMER_KEY: str = ""
    PESAPAL_CONSUMER_SECRET: str = ""
    PESAPAL_ENV: str = "sandbox"  # sandbox or live
    PESAPAL_IPN_URL: str = ""  # e.g. https://your-domain.com/api/billing/pesapal/ipn

    # ─── HIE Facility API (Safaricom) ───
    HIE_API_BASE: str = "https://api.safaricom.co.ke"
    HIE_AUTH_USER: str = ""  # Base64 encoded in Authorization header
    HIE_AUTH_PASS: str = ""

    # ─── DHA Practitioner API ───
    DHA_API_BASE: str = "https://api.dha.go.ke"
    DHA_API_KEY: str = ""
    PESAPAL_CALLBACK_URL: str = ""  # e.g. https://your-domain.com/dashboard/billing?payment=complete

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()

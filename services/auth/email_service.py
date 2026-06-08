"""
ClaimShield AI — Email Service
Sends OTP verification codes via SMTP.

SETUP:
  In .env file, set:
    SMTP_HOST=smtp.gmail.com
    SMTP_PORT=587
    SMTP_USER=your-email@gmail.com
    SMTP_PASSWORD=your-16-char-app-password
    FROM_EMAIL=your-email@gmail.com

  For Gmail:
    1. Enable 2FA on your Google account
    2. Go to https://myaccount.google.com/apppasswords
    3. Generate an "App Password" for "Mail"
    4. Use that 16-character password as SMTP_PASSWORD
"""
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from shared.config import settings


def send_otp_email(to_email: str, code: str, name: str = "") -> bool:
    """Send OTP verification email. Returns True on success."""

    subject = f"ClaimShield AI — Your Verification Code: {code}"

    html = f"""
    <div style="font-family: 'Segoe UI', Arial, sans-serif; max-width: 480px; margin: 0 auto; padding: 40px 30px; background: #ffffff; border-radius: 16px; border: 1px solid #e5e7eb;">
      <div style="text-align: center; margin-bottom: 32px;">
        <div style="display: inline-block; width: 48px; height: 48px; background: linear-gradient(135deg, #0066cc, #004d99); border-radius: 12px; line-height: 48px; font-size: 20px; color: #fff;">🛡</div>
        <h1 style="font-size: 22px; font-weight: 700; color: #0f172a; margin: 16px 0 4px;">ClaimShield AI</h1>
        <p style="font-size: 13px; color: #64748b; margin: 0;">Email Verification</p>
      </div>

      <p style="font-size: 15px; color: #334155; line-height: 1.6; margin-bottom: 24px;">
        Hi{' ' + name if name else ''},<br><br>
        Enter this code to verify your email and activate your ClaimShield account:
      </p>

      <div style="text-align: center; margin: 28px 0;">
        <div style="display: inline-block; background: #f0f2f7; border: 2px solid #0066cc; border-radius: 12px; padding: 16px 40px; letter-spacing: 8px; font-size: 32px; font-weight: 700; color: #0066cc; font-family: 'Courier New', monospace;">
          {code}
        </div>
      </div>

      <p style="font-size: 13px; color: #64748b; text-align: center; margin-bottom: 24px;">
        This code expires in 10 minutes. If you didn't sign up for ClaimShield, ignore this email.
      </p>

      <hr style="border: none; border-top: 1px solid #e5e7eb; margin: 24px 0;">

      <p style="font-size: 11px; color: #94a3b8; text-align: center;">
        © 2025 ClaimShield AI · Powered by Novokraft<br>
        Health Insurance Fraud Detection Platform
      </p>
    </div>
    """

    if not settings.SMTP_HOST or not settings.SMTP_USER or not settings.SMTP_PASSWORD:
        print(f"[EMAIL] SMTP not configured. OTP for {to_email}: {code}")
        print(f"[EMAIL] Configure SMTP_HOST, SMTP_USER, SMTP_PASSWORD in .env")
        return False

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = f"ClaimShield AI <{settings.FROM_EMAIL}>"
        msg["To"] = to_email
        msg.attach(MIMEText(f"Your ClaimShield verification code: {code}", "plain"))
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT) as server:
            server.starttls()
            server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            server.sendmail(settings.FROM_EMAIL, to_email, msg.as_string())

        print(f"[EMAIL] OTP sent to {to_email}")
        return True

    except Exception as e:
        print(f"[EMAIL] Failed to send to {to_email}: {e}")
        print(f"[EMAIL] Fallback — OTP for {to_email}: {code}")
        return False


def send_reset_email(to_email: str, code: str, name: str = "") -> bool:
    """Send password reset email."""
    subject = f"ClaimShield AI — Password Reset Code: {code}"

    html = f"""
    <div style="font-family: 'Segoe UI', Arial, sans-serif; max-width: 480px; margin: 0 auto; padding: 40px 30px; background: #ffffff; border-radius: 16px; border: 1px solid #e5e7eb;">
      <div style="text-align: center; margin-bottom: 32px;">
        <h1 style="font-size: 22px; font-weight: 700; color: #0f172a; margin: 16px 0 4px;">Password Reset</h1>
        <p style="font-size: 13px; color: #64748b; margin: 0;">ClaimShield AI</p>
      </div>
      <p style="font-size: 15px; color: #334155; line-height: 1.6;">
        Hi{' ' + name if name else ''}, enter this code to reset your password:
      </p>
      <div style="text-align: center; margin: 28px 0;">
        <div style="display: inline-block; background: #fef2f2; border: 2px solid #dc2626; border-radius: 12px; padding: 16px 40px; letter-spacing: 8px; font-size: 32px; font-weight: 700; color: #dc2626; font-family: 'Courier New', monospace;">
          {code}
        </div>
      </div>
      <p style="font-size: 13px; color: #64748b; text-align: center;">This code expires in 10 minutes.</p>
      <hr style="border: none; border-top: 1px solid #e5e7eb; margin: 24px 0;">
      <p style="font-size: 11px; color: #94a3b8; text-align: center;">© 2025 ClaimShield AI · Powered by Novokraft</p>
    </div>
    """

    if not settings.SMTP_HOST or not settings.SMTP_USER or not settings.SMTP_PASSWORD:
        print(f"[EMAIL] SMTP not configured. Reset code for {to_email}: {code}")
        return False

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = f"ClaimShield AI <{settings.FROM_EMAIL}>"
        msg["To"] = to_email
        msg.attach(MIMEText(f"Your password reset code: {code}", "plain"))
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT) as server:
            server.starttls()
            server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            server.sendmail(settings.FROM_EMAIL, to_email, msg.as_string())
        return True
    except Exception as e:
        print(f"[EMAIL] Reset email failed for {to_email}: {e}")
        print(f"[EMAIL] Fallback — Reset code for {to_email}: {code}")
        return False

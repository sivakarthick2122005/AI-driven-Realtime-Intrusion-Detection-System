"""
alerting.py — Alert dispatch for the AI NIDS.

- Desktop notifications via plyer
- Email alerts via Gmail SMTP
- Rate limiting: max 1 email per 5 minutes
"""

import smtplib
import time
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from plyer import notification
import os
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger("nids.alerting")

EMAIL_SENDER = os.getenv("EMAIL_SENDER")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD")
EMAIL_RECEIVER = os.getenv("EMAIL_RECEIVER")

_last_email_time = 0
_EMAIL_COOLDOWN_SECONDS = 300


def send_email_alert(subject, message_body):
    """Send an email alert via Gmail SMTP. Rate-limited to 1 per 5 minutes."""
    global _last_email_time

    if not EMAIL_SENDER or not EMAIL_PASSWORD or not EMAIL_RECEIVER:
        logger.info("Email credentials not configured — skipping.")
        return False

    now = time.time()
    if now - _last_email_time < _EMAIL_COOLDOWN_SECONDS:
        return False

    try:
        msg = MIMEMultipart()
        msg['From'] = EMAIL_SENDER
        msg['To'] = EMAIL_RECEIVER
        msg['Subject'] = f"🚨 NIDS ALERT: {subject}"
        msg.attach(MIMEText(message_body, 'plain'))

        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        server.login(EMAIL_SENDER, EMAIL_PASSWORD)
        server.send_message(msg)
        server.quit()

        _last_email_time = now
        logger.info(f"Email alert sent: {subject}")
        return True
    except Exception as e:
        logger.error(f"Failed to send email: {e}")
        return False


def send_desktop_notification(title, message):
    """Show an OS-level desktop notification."""
    try:
        notification.notify(
            title=f"🛡️ NIDS Alert: {title}",
            message=message[:256],
            app_name="AI NIDS",
            timeout=10
        )
        logger.info(f"Desktop notification: {title}")
    except Exception as e:
        logger.warning(f"Failed to show notification: {e}")

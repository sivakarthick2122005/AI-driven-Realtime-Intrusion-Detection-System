import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from plyer import notification
import os
from dotenv import load_dotenv

load_dotenv()

EMAIL_SENDER = os.getenv("EMAIL_SENDER")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD")
EMAIL_RECEIVER = os.getenv("EMAIL_RECEIVER")

def send_email_alert(subject, message_body):
    if not EMAIL_SENDER or not EMAIL_PASSWORD or not EMAIL_RECEIVER:
        print("[Alerting] Email credentials not configured. Skipping email alert.")
        return False
        
    try:
        msg = MIMEMultipart()
        msg['From'] = EMAIL_SENDER
        msg['To'] = EMAIL_RECEIVER
        msg['Subject'] = f"🚨 NIDS ALERT: {subject}"
        
        msg.attach(MIMEText(message_body, 'plain'))
        
        # Connect to Gmail SMTP server
        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        server.login(EMAIL_SENDER, EMAIL_PASSWORD)
        server.send_message(msg)
        server.quit()
        print("[Alerting] Email alert sent successfully.")
        return True
    except Exception as e:
        print(f"[Alerting] Failed to send email alert: {e}")
        return False

def send_desktop_notification(title, message):
    try:
        notification.notify(
            title=f"NIDS Alert: {title}",
            message=message,
            app_name="AI NIDS",
            timeout=10  # Duration in seconds
        )
    except Exception as e:
        print(f"[Alerting] Failed to show desktop notification: {e}")

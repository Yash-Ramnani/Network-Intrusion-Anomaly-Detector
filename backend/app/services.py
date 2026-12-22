import smtplib
from email.message import EmailMessage
import os

def send_test_email():
    host = os.getenv("SMTP_HOST")
    port = int(os.getenv("SMTP_PORT", "587"))
    sender = os.getenv("SMTP_EMAIL")
    password = os.getenv("SMTP_PASSWORD")
    recipient = os.getenv("ADMIN_EMAIL")
    if not all([host, sender, password, recipient]):
        raise ValueError("SMTP_HOST, SMTP_EMAIL, SMTP_PASSWORD, and ADMIN_EMAIL must be configured.")
    message = EmailMessage()
    message["Subject"] = "Network Intrusion Detector - Test Alert"
    message["From"] = sender
    message["To"] = recipient
    message.set_content("This is a test email from the Network Intrusion & Anomaly Detector.")
    with smtplib.SMTP(host, port, timeout=15) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.login(sender, password)
        smtp.send_message(message)

def send_alert_email(alert):
    host = os.getenv("SMTP_HOST")
    port = int(os.getenv("SMTP_PORT", "587"))
    sender = os.getenv("SMTP_EMAIL")
    password = os.getenv("SMTP_PASSWORD")
    recipient = os.getenv("ADMIN_EMAIL")
    if not all([host, sender, password, recipient]):
        return False, "SMTP settings are not configured"
    message = EmailMessage()
    message["Subject"] = f"[{alert['severity']}] {alert['title']}"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        f"Alert: {alert['title']}\nTimestamp: {alert['timestamp']}\n"
        f"Category: {alert['category']}\nSeverity: {alert['severity']}\n"
        f"Confidence: {float(alert['confidence']):.2%}\n"
        f"Source IP: {alert.get('source_ip','Unknown')}\n"
        f"Destination IP: {alert.get('destination_ip','Unknown')}\n\n"
        "Recommended investigation steps:\n"
        "1. Verify source and destination hosts.\n"
        "2. Review firewall, IDS, and endpoint logs.\n"
        "3. Isolate and investigate suspicious assets if confirmed.\n"
        "4. Preserve evidence and follow the incident-response plan."
    )
    try:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.login(sender, password)
            smtp.send_message(message)
        return True, None
    except Exception as exc:
        return False, str(exc)

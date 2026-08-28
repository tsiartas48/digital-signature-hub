import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from app.core.config import settings


def send_otp_email(to_email: str, otp_code: str):
    subject = "Ο κωδικός επαλήθευσης (OTP) σας"
    body = f"""
    Γεια σου,

    Ο κωδικός επαλήθευσης (OTP) σας για σύνδεση στο Digital Signature Hub είναι:

    {otp_code}

    Ο κωδικός λήγει σε 5 λεπτά. Μην τον μοιραστείς με κανέναν.

    Digital Signature Hub
    """

    msg = MIMEMultipart()
    msg["From"] = settings.smtp_user
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    try:
        server = smtplib.SMTP(settings.smtp_host, settings.smtp_port)
        server.starttls()
        server.login(settings.smtp_user, settings.smtp_password)
        server.sendmail(settings.smtp_user, to_email, msg.as_string())
        server.quit()
        return True
    except Exception as e:
        print(f"❌ Σφάλμα αποστολής email: {e}")
        return False


def send_recipient_notification_email(to_email: str, envelope_title: str, reference_code: str):
    subject = "Έχεις έγγραφο προς υπογραφή"
    login_link = "http://localhost:5173/login"
    body = f"""
    Γεια σου,

    Έχεις ένα νέο έγγραφο που περιμένει την υπογραφή σου στο Digital Signature Hub:

    Τίτλος: {envelope_title}
    Κωδικός αναφοράς: {reference_code}

    Συνδέσου εδώ για να το δεις και να το υπογράψεις:
    {login_link}

    Digital Signature Hub
    """

    msg = MIMEMultipart()
    msg["From"] = settings.smtp_user
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    try:
        server = smtplib.SMTP(settings.smtp_host, settings.smtp_port)
        server.starttls()
        server.login(settings.smtp_user, settings.smtp_password)
        server.sendmail(settings.smtp_user, to_email, msg.as_string())
        server.quit()
        return True
    except Exception as e:
        print(f"❌ Σφάλμα αποστολής email (recipient notification): {e}")
        return False
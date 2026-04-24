from sendgrid import SendGridAPIClient
from sendgrid.helpers.mail import Mail
from app.config import settings


def send_otp_email(to_email: str, otp: str):
    try:
        message = Mail(
            from_email=settings.EMAIL_FROM,
            to_emails=to_email,
            subject="Your OTP Code",
            html_content=f"""
            <h2>OTP Verification</h2>
            <p>Your OTP is: <strong>{otp}</strong></p>
            <p>This OTP is valid for 5 minutes.</p>
            """
        )

        sg = SendGridAPIClient(settings.SENDGRID_API_KEY)
        response = sg.send(message)

        print("SendGrid Status:", response.status_code)

        return True

    except Exception as e:
        print("SendGrid Error:", e)
        return False
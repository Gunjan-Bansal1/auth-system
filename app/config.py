from dotenv import load_dotenv
import os

load_dotenv()


class Settings:
    # App config
    APP_NAME: str = os.getenv("APP_NAME", "Auth System")
    DEBUG: bool = os.getenv("DEBUG", "False") == "True"

    # SendGrid config
    SENDGRID_API_KEY: str = os.getenv("SENDGRID_API_KEY")
    EMAIL_FROM: str = os.getenv("EMAIL_FROM")


settings = Settings()
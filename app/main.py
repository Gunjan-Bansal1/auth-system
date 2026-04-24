from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from app.config import settings
from app.database import (
    get_connection,
    create_users_table,
    insert_user,
    get_all_users,
    create_otp_table,
    create_password_resets_table,
    create_otp,
    verify_otp,
    set_user_password,
    login_user,
    reset_password,
)
from app.email_service import send_otp_email

app = FastAPI(title=settings.APP_NAME)

# Allow frontend (file://) to call the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------- STARTUP ---------------- #

@app.on_event("startup")
def startup():
    create_users_table()
    create_otp_table()
    create_password_resets_table()


# ---------------- HEALTH CHECK ---------------- #

@app.get("/")
def read_root():
    return {"message": "Auth system running ✅"}


# ---------------- ADMIN / DEBUG ---------------- #

@app.get("/users")
def get_users():
    return get_all_users()


# ---------------- PYDANTIC MODELS ---------------- #

class EmailRequest(BaseModel):
    email: str

class OtpVerifyRequest(BaseModel):
    email: str
    otp: str

class SignupRequest(BaseModel):
    email: str
    password: str

class LoginRequest(BaseModel):
    email: str
    password: str

class ResetRequest(BaseModel):
    email: str
    new_password: str


# ---------------- SEND OTP ---------------- #

@app.post("/send-otp")
def send_otp(body: EmailRequest):
    email = body.email.strip().lower()

    if not email:
        return {"status": "error", "message": "Email is required."}

    otp = create_otp(email)

    if otp is None:
        return {
            "status": "error",
            "message": "Too many OTP requests. Please wait 10 minutes before trying again."
        }

    # Attempt to send email — OTP is already stored in DB regardless
    email_sent = send_otp_email(email, otp)

    if not email_sent:
        # OTP is in DB but email failed — still allow the user to proceed
        # (useful for testing; in production you may want to change this)
        return {
            "status": "success",
            "message": "OTP generated but email delivery failed. Check server logs."
        }

    return {
        "status": "success",
        "message": "OTP sent to your email. Valid for 5 minutes."
    }


# ---------------- VERIFY OTP ---------------- #

@app.post("/verify-otp")
def verify(body: OtpVerifyRequest):
    return verify_otp(body.email, body.otp)


# ---------------- SIGNUP (set password) ---------------- #

@app.post("/signup")
def signup(body: SignupRequest):
    return set_user_password(body.email, body.password)


# ---------------- LOGIN ---------------- #

@app.post("/login")
def login(body: LoginRequest):
    return login_user(body.email, body.password)


# ---------------- RESET PASSWORD ---------------- #

@app.post("/reset-password")
def reset(body: ResetRequest):
    return reset_password(body.email, body.new_password)
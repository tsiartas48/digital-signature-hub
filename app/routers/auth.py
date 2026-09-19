from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from datetime import datetime
from app.core.auth_deps import get_current_user


from app.core.database import get_db
from app.models.models import User, OtpVerification
from app.schemas.schemas import (
    UserRegister, UserLogin, OtpVerifyRequest,
    TokenResponse, TempTokenResponse, UserResponse
)
from app.services.security_service import (
    hash_password, verify_password,
    create_access_token, create_temp_otp_token, decode_token
)
from app.services.otp_service import generate_otp_code, hash_otp, get_otp_expiry
from app.services.email_service import send_otp_email

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post("/register", response_model=UserResponse)
def register(user_data: UserRegister, db: Session = Depends(get_db)):
    existing_user = db.query(User).filter(User.email == user_data.email).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Το email χρησιμοποιείται ήδη.")

    new_user = User(
        email=user_data.email,
        password_hash=hash_password(user_data.password),
        phone_number=user_data.phone_number,
        role=user_data.role,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/login", response_model=TempTokenResponse)
def login(credentials: UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == credentials.email).first()
    if not user or not verify_password(credentials.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Λάθος email ή κωδικός.")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Ο λογαριασμός έχει απενεργοποιηθεί.")

    otp_code = generate_otp_code()
    otp_entry = OtpVerification(
        user_id=user.id,
        otp_code_hash=hash_otp(otp_code),
        channel="email",
        expires_at=get_otp_expiry(),
    )
    db.add(otp_entry)
    db.commit()

    email_sent = send_otp_email(user.email, otp_code)
    if not email_sent:
        raise HTTPException(status_code=500, detail="Αποτυχία αποστολής OTP email.")

    temp_token = create_temp_otp_token(str(user.id))
    return TempTokenResponse(temp_token=temp_token)


@router.post("/verify-otp", response_model=TokenResponse)
def verify_otp(data: OtpVerifyRequest, db: Session = Depends(get_db)):
    try:
        payload = decode_token(data.temp_token)
        if payload.get("purpose") != "otp_pending":
            raise HTTPException(status_code=401, detail="Μη έγκυρο token.")
        user_id = payload.get("sub")
    except Exception:
        raise HTTPException(status_code=401, detail="Το token έληξε ή είναι μη έγκυρο.")

    otp_entry = (
        db.query(OtpVerification)
        .filter(OtpVerification.user_id == user_id, OtpVerification.verified_at.is_(None))
        .order_by(OtpVerification.created_at.desc())
        .first()
    )

    if not otp_entry:
        raise HTTPException(status_code=400, detail="Δεν βρέθηκε ενεργό OTP.")

    if otp_entry.expires_at < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Ο κωδικός OTP έληξε.")

    if otp_entry.otp_code_hash != hash_otp(data.otp_code):
        otp_entry.attempts += 1
        db.commit()
        raise HTTPException(status_code=400, detail="Λάθος κωδικός OTP.")

    otp_entry.verified_at = datetime.utcnow()
    db.commit()

    access_token = create_access_token({"sub": user_id})
    return TokenResponse(access_token=access_token)
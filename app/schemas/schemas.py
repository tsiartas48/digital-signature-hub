from pydantic import BaseModel, EmailStr, field_validator
from datetime import datetime
from typing import Optional


# ---------- AUTH ----------

class UserRegister(BaseModel):
    email: EmailStr
    password: str
    phone_number: Optional[str] = None
    role: str = "signer"


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class OtpVerifyRequest(BaseModel):
    otp_code: str
    temp_token: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class TempTokenResponse(BaseModel):
    temp_token: str
    message: str = "OTP στάλθηκε στο email σας."


# ---------- USER ----------

class UserResponse(BaseModel):
    id: str
    email: str
    role: str
    created_at: datetime

    @field_validator("id", mode="before")
    @classmethod
    def convert_uuid(cls, v):
        return str(v)

    class Config:
        from_attributes = True


# ---------- ENVELOPE ----------

class EnvelopeCreate(BaseModel):
    title: str
    reference_code: str


class EnvelopeResponse(BaseModel):
    id: str
    title: str
    reference_code: str
    status: str
    created_at: datetime

    @field_validator("id", mode="before")
    @classmethod
    def convert_uuid(cls, v):
        return str(v)

    class Config:
        from_attributes = True


# ---------- DOCUMENT ----------

class DocumentResponse(BaseModel):
    id: str
    filename: str
    file_path: str
    signed_file_path: Optional[str] = None
    page_count: Optional[int] = None
    created_at: datetime

    @field_validator("id", mode="before")
    @classmethod
    def convert_uuid(cls, v):
        return str(v)

    class Config:
        from_attributes = True


# ---------- RECIPIENT ----------

class RecipientCreate(BaseModel):
    user_email: EmailStr


class RecipientResponse(BaseModel):
    id: str
    user_id: str
    status: str
    invited_at: datetime

    @field_validator("id", "user_id", mode="before")
    @classmethod
    def convert_uuid(cls, v):
        return str(v)

    class Config:
        from_attributes = True


# ---------- SIGNATURE ----------

class SignatureCreate(BaseModel):
    signature_data: str


class SignatureResponse(BaseModel):
    id: str
    is_verified: bool
    verification_method: Optional[str] = None
    signed_at: datetime

    @field_validator("id", mode="before")
    @classmethod
    def convert_uuid(cls, v):
        return str(v)

    class Config:
        from_attributes = True


# ---------- SIGN OTP (δεύτερη επαλήθευση κατά την υπογραφή) ----------

class SignOtpResponse(BaseModel):
    message: str = "OTP στάλθηκε στο email σας για επιβεβαίωση υπογραφής."


class SignatureCreateWithOtp(BaseModel):
    signature_data: str
    otp_code: str
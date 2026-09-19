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
    phone_number: Optional[str] = None
    role: str
    is_active: bool
    created_at: datetime

    @field_validator("id", mode="before")
    @classmethod
    def convert_uuid(cls, v):
        return str(v)

    class Config:
        from_attributes = True


class UserAdminCreate(BaseModel):
    email: EmailStr
    password: str
    phone_number: Optional[str] = None
    role: str = "signer"


class UserAdminUpdate(BaseModel):
    phone_number: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    password: Optional[str] = None


# ---------- CUSTOMER ----------

class CustomerCreate(BaseModel):
    name: str
    identification_number: Optional[str] = None
    email: Optional[EmailStr] = None
    phone_number: Optional[str] = None
    address: Optional[str] = None


class CustomerUpdate(BaseModel):
    name: Optional[str] = None
    identification_number: Optional[str] = None
    email: Optional[EmailStr] = None
    phone_number: Optional[str] = None
    address: Optional[str] = None
    is_active: Optional[bool] = None


class CustomerResponse(BaseModel):
    id: str
    name: str
    identification_number: Optional[str] = None
    email: Optional[str] = None
    phone_number: Optional[str] = None
    address: Optional[str] = None
    is_active: bool
    created_at: datetime

    @field_validator("id", mode="before")
    @classmethod
    def convert_uuid(cls, v):
        return str(v)

    class Config:
        from_attributes = True


# ---------- ADMIN SETTINGS ----------

class AdminSettingsUpdate(BaseModel):
    timestamp_enabled: Optional[bool] = None
    tsa_url: Optional[str] = None
    tsa_username: Optional[str] = None
    tsa_password: Optional[str] = None
    certificate_common_name: Optional[str] = None
    certificate_organization: Optional[str] = None
    certificate_country: Optional[str] = None
    certificate_valid_days: Optional[int] = None


class AdminSettingsResponse(BaseModel):
    id: str
    timestamp_enabled: bool
    tsa_url: Optional[str] = None
    tsa_username: Optional[str] = None
    certificate_common_name: Optional[str] = None
    certificate_organization: Optional[str] = None
    certificate_country: Optional[str] = None
    certificate_valid_days: int
    updated_at: Optional[datetime] = None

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
    customer_id: str


class EnvelopeResponse(BaseModel):
    id: str
    title: str
    reference_code: str
    status: str
    created_at: datetime
    customer_id: Optional[str] = None
    customer: Optional[CustomerResponse] = None

    @field_validator("id", "customer_id", mode="before")
    @classmethod
    def convert_uuid(cls, v):
        return str(v) if v is not None else v

    class Config:
        from_attributes = True


# ---------- DOCUMENT ----------

class DocumentResponse(BaseModel):
    id: str
    filename: str
    file_path: str
    signed_file_path: Optional[str] = None
    pades_signed: bool = False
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
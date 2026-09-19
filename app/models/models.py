import uuid
from datetime import datetime
from sqlalchemy import (
    Column, Unicode, UnicodeText, Boolean, Integer, DateTime, ForeignKey
)
from sqlalchemy.dialects.mssql import UNIQUEIDENTIFIER
from sqlalchemy.orm import relationship
from app.core.database import Base


def generate_uuid():
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id = Column(UNIQUEIDENTIFIER, primary_key=True, default=generate_uuid)
    email = Column(Unicode(255), unique=True, nullable=False)
    password_hash = Column(Unicode(255), nullable=False)
    phone_number = Column(Unicode(20), nullable=True)
    role = Column(Unicode(20), nullable=False, default="signer")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    envelopes_created = relationship("Envelope", back_populates="creator")
    recipient_entries = relationship("EnvelopeRecipient", back_populates="user")
    otp_verifications = relationship("OtpVerification", back_populates="user")
    customers_created = relationship("Customer", back_populates="creator")


class OtpVerification(Base):
    __tablename__ = "otp_verifications"

    id = Column(UNIQUEIDENTIFIER, primary_key=True, default=generate_uuid)
    user_id = Column(UNIQUEIDENTIFIER, ForeignKey("users.id"), nullable=False)
    otp_code_hash = Column(Unicode(255), nullable=False)
    channel = Column(Unicode(10), nullable=False)
    purpose = Column(Unicode(20), nullable=False, default="login")  # "login" ή "sign"
    envelope_id = Column(UNIQUEIDENTIFIER, ForeignKey("envelopes.id"), nullable=True)  # μόνο για purpose="sign"
    expires_at = Column(DateTime, nullable=False)
    verified_at = Column(DateTime, nullable=True)
    attempts = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="otp_verifications")


class Customer(Base):
    __tablename__ = "customers"

    id = Column(UNIQUEIDENTIFIER, primary_key=True, default=generate_uuid)
    created_by = Column(UNIQUEIDENTIFIER, ForeignKey("users.id"), nullable=False)
    name = Column(Unicode(255), nullable=False)
    identification_number = Column(Unicode(50), nullable=True)  # ΑΦΜ / ΑΔΤ / κωδικός ταυτοποίησης
    email = Column(Unicode(255), nullable=True)
    phone_number = Column(Unicode(20), nullable=True)
    address = Column(Unicode(500), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    creator = relationship("User", back_populates="customers_created")
    envelopes = relationship("Envelope", back_populates="customer")


class Envelope(Base):
    __tablename__ = "envelopes"

    id = Column(UNIQUEIDENTIFIER, primary_key=True, default=generate_uuid)
    created_by = Column(UNIQUEIDENTIFIER, ForeignKey("users.id"), nullable=False)
    customer_id = Column(UNIQUEIDENTIFIER, ForeignKey("customers.id"), nullable=True)
    title = Column(Unicode(255), nullable=False)
    reference_code = Column(Unicode(50), unique=True, nullable=False)
    status = Column(Unicode(20), nullable=False, default="pending")
    created_at = Column(DateTime, default=datetime.utcnow)

    creator = relationship("User", back_populates="envelopes_created")
    customer = relationship("Customer", back_populates="envelopes")
    documents = relationship("Document", back_populates="envelope")
    recipients = relationship("EnvelopeRecipient", back_populates="envelope")
    audit_logs = relationship("AuditLog", back_populates="envelope")


class Document(Base):
    __tablename__ = "documents"

    id = Column(UNIQUEIDENTIFIER, primary_key=True, default=generate_uuid)
    envelope_id = Column(UNIQUEIDENTIFIER, ForeignKey("envelopes.id"), nullable=False)
    filename = Column(Unicode(255), nullable=False)
    file_path = Column(Unicode(500), nullable=False)
    file_hash = Column(Unicode(255), nullable=True)
    signed_file_path = Column(Unicode(500), nullable=True)  # ΝΕΟ: σφραγισμένη (ορατά υπογεγραμμένη) έκδοση
    pades_signed = Column(Boolean, nullable=False, default=False)  # True αν πέτυχε η ενσωματωμένη υπογραφή PAdES
    page_count = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    envelope = relationship("Envelope", back_populates="documents")


class EnvelopeRecipient(Base):
    __tablename__ = "envelope_recipients"

    id = Column(UNIQUEIDENTIFIER, primary_key=True, default=generate_uuid)
    envelope_id = Column(UNIQUEIDENTIFIER, ForeignKey("envelopes.id"), nullable=False)
    user_id = Column(UNIQUEIDENTIFIER, ForeignKey("users.id"), nullable=False)
    status = Column(Unicode(20), nullable=False, default="pending")
    invited_at = Column(DateTime, default=datetime.utcnow)

    envelope = relationship("Envelope", back_populates="recipients")
    user = relationship("User", back_populates="recipient_entries")
    signature = relationship("Signature", back_populates="recipient", uselist=False)


class Signature(Base):
    __tablename__ = "signatures"

    id = Column(UNIQUEIDENTIFIER, primary_key=True, default=generate_uuid)
    recipient_id = Column(UNIQUEIDENTIFIER, ForeignKey("envelope_recipients.id"), nullable=False)
    signature_data = Column(UnicodeText, nullable=False)
    is_verified = Column(Boolean, default=False)
    verification_method = Column(Unicode(20), nullable=True)
    signature_hash = Column(Unicode(64), nullable=True)  # cryptographic seal (SHA-256)
    ip_address = Column(Unicode(50), nullable=True)  # ΝΕΟ: IP address κατά την υπογραφή
    signed_at = Column(DateTime, default=datetime.utcnow)

    recipient = relationship("EnvelopeRecipient", back_populates="signature")


class AdminSettings(Base):
    """Καθολικές ρυθμίσεις (μία μοναδική γραμμή) για χρονοσήμανση (timestamp)
    και ψηφιακό πιστοποιητικό, που χρησιμοποιούνται κατά τη σφράγιση εγγράφων."""
    __tablename__ = "admin_settings"

    id = Column(UNIQUEIDENTIFIER, primary_key=True, default=generate_uuid)

    # Ρυθμίσεις χρονοσήμανσης (timestamp / TSA)
    timestamp_enabled = Column(Boolean, nullable=False, default=False)
    tsa_url = Column(Unicode(500), nullable=True)
    tsa_username = Column(Unicode(255), nullable=True)
    tsa_password = Column(Unicode(255), nullable=True)

    # Ρυθμίσεις ψηφιακού πιστοποιητικού
    certificate_common_name = Column(Unicode(255), nullable=True)
    certificate_organization = Column(Unicode(255), nullable=True)
    certificate_country = Column(Unicode(2), nullable=True)
    certificate_valid_days = Column(Integer, nullable=False, default=365)

    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(UNIQUEIDENTIFIER, primary_key=True, default=generate_uuid)
    envelope_id = Column(UNIQUEIDENTIFIER, ForeignKey("envelopes.id"), nullable=True)
    user_id = Column(UNIQUEIDENTIFIER, ForeignKey("users.id"), nullable=True)
    event_type = Column(Unicode(50), nullable=False)
    ip_address = Column(Unicode(50), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    envelope = relationship("Envelope", back_populates="audit_logs")
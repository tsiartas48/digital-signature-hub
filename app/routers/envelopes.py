import os
import shutil
import hashlib
import logging
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Request
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.auth_deps import get_current_user, require_admin
from app.models.models import (
    User, Envelope, Document, EnvelopeRecipient, Signature, AuditLog,
    OtpVerification, Customer, AdminSettings,
)
from app.schemas.schemas import (
    EnvelopeCreate, EnvelopeResponse, DocumentResponse,
    RecipientCreate, RecipientResponse, SignatureResponse,
    SignOtpResponse, SignatureCreateWithOtp
)
from app.services.email_service import send_recipient_notification_email, send_otp_email
from app.services.otp_service import generate_otp_code, hash_otp, get_otp_expiry
from app.services.pdf_seal_service import create_sealed_pdf
from app.services.pades_signing_service import apply_pades_signature
import base64
from io import BytesIO
from reportlab.lib.utils import ImageReader

router = APIRouter(prefix="/envelopes", tags=["Envelopes"])
logger = logging.getLogger(__name__)

UPLOAD_DIR = "uploads"


def log_event(db: Session, envelope_id, user_id, event_type: str, ip_address: str = None):
    entry = AuditLog(envelope_id=envelope_id, user_id=user_id, event_type=event_type, ip_address=ip_address)
    db.add(entry)
    db.commit()


def get_client_ip(request: Request) -> str:
    """Επιστρέφει το IP address του client, λαμβάνοντας υπόψη τυχόν proxy headers."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else None


def has_access_to_envelope(db: Session, envelope: Envelope, current_user: User) -> bool:
    """Επιστρέφει True αν ο χρήστης είναι ο admin-δημιουργός ή recipient του envelope."""
    is_owner_admin = current_user.role == "company_admin" and envelope.created_by == current_user.id
    is_recipient = (
        db.query(EnvelopeRecipient)
        .filter(
            EnvelopeRecipient.envelope_id == envelope.id,
            EnvelopeRecipient.user_id == current_user.id,
        )
        .first()
        is not None
    )
    return is_owner_admin or is_recipient


def generate_sealed_documents(db: Session, envelope: Envelope):
    """Δημιουργεί σφραγισμένο (με ορατό πιστοποιητικό) αντίγραφο κάθε PDF εγγράφου
    του envelope, μόλις αυτό ολοκληρωθεί (status == completed)."""
    documents = db.query(Document).filter(Document.envelope_id == envelope.id).all()
    recipients = db.query(EnvelopeRecipient).filter(EnvelopeRecipient.envelope_id == envelope.id).all()
    admin_settings = db.query(AdminSettings).first()

    combined_file_hashes = "|".join(sorted(doc.file_hash or "" for doc in documents))

    signatures_info = []
    for recipient in recipients:
        signature = recipient.signature
        if not signature:
            continue
        signer_user = db.query(User).filter(User.id == recipient.user_id).first()

        expected_seal_source = (
            f"{combined_file_hashes}|{recipient.user_id}|"
            f"{signature.signature_data}|{signature.signed_at.isoformat()}"
        )
        expected_hash = hashlib.sha256(expected_seal_source.encode("utf-8")).hexdigest()
        is_valid = expected_hash == signature.signature_hash

        signature_image_reader = None
        try:
            if signature.signature_data and signature.signature_data.startswith("data:image"):
                header, b64data = signature.signature_data.split(",", 1)
                img_bytes = base64.b64decode(b64data)
                signature_image_reader = ImageReader(BytesIO(img_bytes))
        except Exception:
            signature_image_reader = None

        signatures_info.append({
            "email": signer_user.email if signer_user else "(άγνωστο email)",
            "signed_at": signature.signed_at.strftime("%d/%m/%Y %H:%M"),
            "verification_method": (
                "Password + OTP login + OTP υπογραφής"
                if signature.verification_method == "otp_login+otp_sign"
                else (signature.verification_method or "-")
            ),
            "ip_address": signature.ip_address,
            "signature_hash": signature.signature_hash or "",
            "valid": is_valid,
            "signature_image_reader": signature_image_reader,
        })

    for document in documents:
        if not document.filename.lower().endswith(".pdf"):
            continue
        envelope_folder = os.path.join(UPLOAD_DIR, str(envelope.id))
        signed_filename = f"signed_{document.filename}"
        output_path = os.path.join(envelope_folder, signed_filename)
        try:
            create_sealed_pdf(document.file_path, envelope, signatures_info, output_path, admin_settings)
            document.signed_file_path = output_path

            # Πάνω στο ήδη οπτικά σφραγισμένο PDF, εφαρμόζουμε επιπλέον μια
            # πραγματική, ενσωματωμένη ψηφιακή υπογραφή PDF (PAdES-B-B/B-T),
            # ώστε το τελικό αρχείο να φέρει και τεχνική κρυπτογραφική
            # υπογραφή, ορατή στο Signature Panel εφαρμογών όπως το Adobe
            # Acrobat. Τυχόν αποτυχία (π.χ. μη διαθέσιμο TSA/δίκτυο) δεν
            # μπλοκάρει την ολοκλήρωση του envelope — το έγγραφο παραμένει
            # έγκυρο με μόνο την οπτική σφραγίδα.
            pades_temp_path = output_path + ".pades.tmp"
            try:
                apply_pades_signature(
                    output_path,
                    pades_temp_path,
                    signer_name="Digital Signature Hub System",
                    reason=f"Ηλεκτρονική επισφράγιση εγγράφου - {envelope.reference_code}",
                    location="Greece",
                )
                os.replace(pades_temp_path, output_path)
                document.pades_signed = True
            except Exception as pades_error:
                logger.warning(f"⚠️ Αποτυχία εφαρμογής PAdES υπογραφής για {output_path}: {pades_error}")
                document.pades_signed = False
                if os.path.exists(pades_temp_path):
                    os.remove(pades_temp_path)
        except Exception as e:
            print(f"❌ Σφάλμα δημιουργίας σφραγισμένου PDF: {e}")

    db.commit()


# ---------- CREATE ENVELOPE (μόνο admin) ----------

@router.post("/", response_model=EnvelopeResponse)
def create_envelope(
    data: EnvelopeCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    existing = db.query(Envelope).filter(Envelope.reference_code == data.reference_code).first()
    if existing:
        raise HTTPException(status_code=400, detail="Ο κωδικός αναφοράς χρησιμοποιείται ήδη.")

    customer = (
        db.query(Customer)
        .filter(Customer.id == data.customer_id, Customer.created_by == current_user.id)
        .first()
    )
    if not customer:
        raise HTTPException(status_code=404, detail="Ο πελάτης δεν βρέθηκε.")

    envelope = Envelope(
        created_by=current_user.id,
        customer_id=customer.id,
        title=data.title,
        reference_code=data.reference_code,
        status="pending",
    )
    db.add(envelope)
    db.commit()
    db.refresh(envelope)

    log_event(db, envelope.id, current_user.id, "envelope_created", get_client_ip(request))
    return envelope


# ---------- LIST ENVELOPES (ανάλογα με τον ρόλο) ----------

@router.get("/", response_model=list[EnvelopeResponse])
def list_envelopes(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.role == "company_admin":
        envelopes = db.query(Envelope).filter(Envelope.created_by == current_user.id).all()
    else:
        envelopes = (
            db.query(Envelope)
            .join(EnvelopeRecipient)
            .filter(EnvelopeRecipient.user_id == current_user.id)
            .all()
        )
    return envelopes


# ---------- ENVELOPE DETAILS ----------

@router.get("/{envelope_id}", response_model=EnvelopeResponse)
def get_envelope(
    envelope_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    envelope = db.query(Envelope).filter(Envelope.id == envelope_id).first()
    if not envelope:
        raise HTTPException(status_code=404, detail="Το envelope δεν βρέθηκε.")
    return envelope


# ---------- UPLOAD DOCUMENT (μόνο admin) ----------

@router.post("/{envelope_id}/documents", response_model=DocumentResponse)
def upload_document(
    envelope_id: str,
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    envelope = db.query(Envelope).filter(Envelope.id == envelope_id).first()
    if not envelope:
        raise HTTPException(status_code=404, detail="Το envelope δεν βρέθηκε.")

    envelope_folder = os.path.join(UPLOAD_DIR, str(envelope_id))
    os.makedirs(envelope_folder, exist_ok=True)

    file_path = os.path.join(envelope_folder, file.filename)
    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    with open(file_path, "rb") as f:
        file_hash = hashlib.sha256(f.read()).hexdigest()

    document = Document(
        envelope_id=envelope_id,
        filename=file.filename,
        file_path=file_path,
        file_hash=file_hash,
    )
    db.add(document)
    db.commit()
    db.refresh(document)

    log_event(db, envelope_id, current_user.id, "document_uploaded", get_client_ip(request))
    return document


# ---------- LIST DOCUMENTS (admin ή recipient) ----------

@router.get("/{envelope_id}/documents", response_model=list[DocumentResponse])
def list_documents(
    envelope_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    envelope = db.query(Envelope).filter(Envelope.id == envelope_id).first()
    if not envelope:
        raise HTTPException(status_code=404, detail="Το envelope δεν βρέθηκε.")

    if not has_access_to_envelope(db, envelope, current_user):
        raise HTTPException(status_code=403, detail="Δεν έχεις πρόσβαση σε αυτό το envelope.")

    return db.query(Document).filter(Document.envelope_id == envelope_id).all()


# ---------- DOWNLOAD/VIEW DOCUMENT FILE (admin ή recipient) ----------

@router.get("/{envelope_id}/documents/{document_id}/file")
def get_document_file(
    envelope_id: str,
    document_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    envelope = db.query(Envelope).filter(Envelope.id == envelope_id).first()
    if not envelope:
        raise HTTPException(status_code=404, detail="Το envelope δεν βρέθηκε.")

    if not has_access_to_envelope(db, envelope, current_user):
        raise HTTPException(status_code=403, detail="Δεν έχεις πρόσβαση σε αυτό το envelope.")

    document = (
        db.query(Document)
        .filter(Document.id == document_id, Document.envelope_id == envelope_id)
        .first()
    )
    if not document:
        raise HTTPException(status_code=404, detail="Το έγγραφο δεν βρέθηκε.")

    if not os.path.exists(document.file_path):
        raise HTTPException(status_code=404, detail="Το αρχείο δεν βρέθηκε στον server.")

    return FileResponse(document.file_path, filename=document.filename)


# ---------- DOWNLOAD SEALED (SIGNED) DOCUMENT (admin ή recipient) ----------

@router.get("/{envelope_id}/documents/{document_id}/signed-file")
def get_signed_document_file(
    envelope_id: str,
    document_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    envelope = db.query(Envelope).filter(Envelope.id == envelope_id).first()
    if not envelope:
        raise HTTPException(status_code=404, detail="Το envelope δεν βρέθηκε.")

    if not has_access_to_envelope(db, envelope, current_user):
        raise HTTPException(status_code=403, detail="Δεν έχεις πρόσβαση σε αυτό το envelope.")

    document = (
        db.query(Document)
        .filter(Document.id == document_id, Document.envelope_id == envelope_id)
        .first()
    )
    if not document:
        raise HTTPException(status_code=404, detail="Το έγγραφο δεν βρέθηκε.")

    if not document.signed_file_path or not os.path.exists(document.signed_file_path):
        raise HTTPException(
            status_code=404,
            detail="Δεν υπάρχει ακόμα σφραγισμένη έκδοση αυτού του εγγράφου (το envelope πρέπει να έχει ολοκληρωθεί).",
        )

    return FileResponse(
        document.signed_file_path,
        filename=f"signed_{document.filename}",
    )


# ---------- ADD RECIPIENT (μόνο admin) ----------

@router.post("/{envelope_id}/recipients", response_model=RecipientResponse)
def add_recipient(
    envelope_id: str,
    data: RecipientCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    envelope = db.query(Envelope).filter(Envelope.id == envelope_id).first()
    if not envelope:
        raise HTTPException(status_code=404, detail="Το envelope δεν βρέθηκε.")

    signer = db.query(User).filter(User.email == data.user_email).first()
    if not signer:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε χρήστης με αυτό το email.")

    existing_recipient = (
        db.query(EnvelopeRecipient)
        .filter(
            EnvelopeRecipient.envelope_id == envelope_id,
            EnvelopeRecipient.user_id == signer.id,
        )
        .first()
    )
    if existing_recipient:
        raise HTTPException(status_code=400, detail="Ο χρήστης είναι ήδη recipient σε αυτό το envelope.")

    recipient = EnvelopeRecipient(envelope_id=envelope_id, user_id=signer.id)
    db.add(recipient)
    db.commit()
    db.refresh(recipient)

    log_event(db, envelope_id, current_user.id, "recipient_added", get_client_ip(request))

    send_recipient_notification_email(signer.email, envelope.title, envelope.reference_code)

    return recipient


# ---------- REQUEST SIGN OTP (ο ίδιος ο recipient, πριν την οριστικοποίηση υπογραφής) ----------

@router.post("/{envelope_id}/request-sign-otp", response_model=SignOtpResponse)
def request_sign_otp(
    envelope_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    recipient = (
        db.query(EnvelopeRecipient)
        .filter(
            EnvelopeRecipient.envelope_id == envelope_id,
            EnvelopeRecipient.user_id == current_user.id,
        )
        .first()
    )
    if not recipient:
        raise HTTPException(status_code=403, detail="Δεν είσαι ορισμένος signer για αυτό το envelope.")

    if recipient.status == "signed":
        raise HTTPException(status_code=400, detail="Έχεις ήδη υπογράψει αυτό το envelope.")

    otp_code = generate_otp_code()
    otp_entry = OtpVerification(
        user_id=current_user.id,
        otp_code_hash=hash_otp(otp_code),
        channel="email",
        purpose="sign",
        envelope_id=envelope_id,
        expires_at=get_otp_expiry(),
    )
    db.add(otp_entry)
    db.commit()

    email_sent = send_otp_email(current_user.email, otp_code)
    if not email_sent:
        raise HTTPException(status_code=500, detail="Αποτυχία αποστολής OTP email.")

    log_event(db, envelope_id, current_user.id, "sign_otp_requested", get_client_ip(request))

    return SignOtpResponse()


# ---------- SIGN (ο ίδιος ο recipient, απαιτεί έγκυρο sign-OTP) ----------

@router.post("/{envelope_id}/sign", response_model=SignatureResponse)
def sign_envelope(
    envelope_id: str,
    data: SignatureCreateWithOtp,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    recipient = (
        db.query(EnvelopeRecipient)
        .filter(
            EnvelopeRecipient.envelope_id == envelope_id,
            EnvelopeRecipient.user_id == current_user.id,
        )
        .first()
    )
    if not recipient:
        raise HTTPException(status_code=403, detail="Δεν είσαι ορισμένος signer για αυτό το envelope.")

    if recipient.status == "signed":
        raise HTTPException(status_code=400, detail="Έχεις ήδη υπογράψει αυτό το envelope.")

    # Έλεγχος του δεύτερου OTP (ειδικά για την υπογραφή αυτού του envelope)
    otp_entry = (
        db.query(OtpVerification)
        .filter(
            OtpVerification.user_id == current_user.id,
            OtpVerification.envelope_id == envelope_id,
            OtpVerification.purpose == "sign",
            OtpVerification.verified_at.is_(None),
        )
        .order_by(OtpVerification.created_at.desc())
        .first()
    )

    if not otp_entry:
        raise HTTPException(status_code=400, detail="Δεν βρέθηκε ενεργό OTP υπογραφής. Ζήτησε νέο κωδικό.")

    if otp_entry.expires_at < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Ο κωδικός OTP έληξε. Ζήτησε νέο κωδικό.")

    if otp_entry.otp_code_hash != hash_otp(data.otp_code):
        otp_entry.attempts += 1
        db.commit()
        raise HTTPException(status_code=400, detail="Λάθος κωδικός OTP.")

    otp_entry.verified_at = datetime.utcnow()
    db.commit()

    client_ip = get_client_ip(request)

    # Συλλογή file_hash όλων των εγγράφων του envelope, για το cryptographic seal
    documents = db.query(Document).filter(Document.envelope_id == envelope_id).all()
    combined_file_hashes = "|".join(sorted(doc.file_hash or "" for doc in documents))

    signed_at = datetime.utcnow()

    # Cryptographic seal: SHA-256 πάνω σε (file hashes + signer + signature data + timestamp)
    seal_source = f"{combined_file_hashes}|{current_user.id}|{data.signature_data}|{signed_at.isoformat()}"
    signature_hash = hashlib.sha256(seal_source.encode("utf-8")).hexdigest()

    signature = Signature(
        recipient_id=recipient.id,
        signature_data=data.signature_data,
        is_verified=True,
        verification_method="otp_login+otp_sign",
        signature_hash=signature_hash,
        ip_address=client_ip,
        signed_at=signed_at,
    )
    db.add(signature)

    recipient.status = "signed"

    envelope = db.query(Envelope).filter(Envelope.id == envelope_id).first()
    all_recipients = db.query(EnvelopeRecipient).filter(EnvelopeRecipient.envelope_id == envelope_id).all()

    unique_user_ids = {r.user_id for r in all_recipients}
    signed_user_ids = {r.user_id for r in all_recipients if r.status == "signed"}

    if unique_user_ids == signed_user_ids:
        envelope.status = "completed"
    else:
        envelope.status = "in_progress"

    db.commit()
    db.refresh(signature)

    # Η SQL Server στρογγυλοποιεί το DateTime -> ξαναϋπολογίζουμε το seal με το
    # πραγματικό αποθηκευμένο signed_at, ώστε η μελλοντική επαλήθευση να ταιριάζει πάντα.
    corrected_seal_source = (
        f"{combined_file_hashes}|{current_user.id}|{data.signature_data}|{signature.signed_at.isoformat()}"
    )
    corrected_hash = hashlib.sha256(corrected_seal_source.encode("utf-8")).hexdigest()
    signature.signature_hash = corrected_hash
    db.commit()
    db.refresh(signature)

    log_event(db, envelope_id, current_user.id, "signature_completed", client_ip)

    # Αν το envelope μόλις ολοκληρώθηκε, δημιουργούμε τη σφραγισμένη (ορατά υπογεγραμμένη) έκδοση του PDF
    if envelope.status == "completed":
        generate_sealed_documents(db, envelope)

    return signature


# ---------- VERIFY SIGNATURE (admin ή recipient) ----------

@router.get("/{envelope_id}/verify")
def verify_signatures(
    envelope_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Επανυπολογίζει το cryptographic seal κάθε υπογραφής του envelope και
    επιβεβαιώνει ότι ταιριάζει με το αποθηκευμένο signature_hash."""
    envelope = db.query(Envelope).filter(Envelope.id == envelope_id).first()
    if not envelope:
        raise HTTPException(status_code=404, detail="Το envelope δεν βρέθηκε.")

    if not has_access_to_envelope(db, envelope, current_user):
        raise HTTPException(status_code=403, detail="Δεν έχεις πρόσβαση σε αυτό το envelope.")

    documents = db.query(Document).filter(Document.envelope_id == envelope_id).all()
    combined_file_hashes = "|".join(sorted(doc.file_hash or "" for doc in documents))

    recipients = db.query(EnvelopeRecipient).filter(EnvelopeRecipient.envelope_id == envelope_id).all()

    results = []
    for recipient in recipients:
        signer_user = db.query(User).filter(User.id == recipient.user_id).first()
        signer_email = signer_user.email if signer_user else None

        signature = recipient.signature
        if not signature:
            results.append({
                "recipient_id": str(recipient.id),
                "user_id": str(recipient.user_id),
                "email": signer_email,
                "status": recipient.status,
                "signature_valid": None,
                "detail": "Δεν έχει υπογράψει ακόμα.",
            })
            continue

        expected_seal_source = (
            f"{combined_file_hashes}|{recipient.user_id}|"
            f"{signature.signature_data}|{signature.signed_at.isoformat()}"
        )
        expected_hash = hashlib.sha256(expected_seal_source.encode("utf-8")).hexdigest()
        is_valid = expected_hash == signature.signature_hash

        results.append({
            "recipient_id": str(recipient.id),
            "user_id": str(recipient.user_id),
            "email": signer_email,
            "status": recipient.status,
            "signature_valid": is_valid,
            "verification_method": signature.verification_method,
            "ip_address": signature.ip_address,
            "signed_at": signature.signed_at.isoformat(),
            "detail": "Η υπογραφή είναι αυθεντική." if is_valid else "⚠️ Η υπογραφή ΔΕΝ ταιριάζει με το αρχικό seal!",
        })

    return {
        "envelope_id": str(envelope.id),
        "envelope_status": envelope.status,
        "signatures": results,
    }


# ---------- AUDIT TRAIL (admin ή recipient) ----------

@router.get("/{envelope_id}/audit-trail")
def get_audit_trail(
    envelope_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    envelope = db.query(Envelope).filter(Envelope.id == envelope_id).first()
    if not envelope:
        raise HTTPException(status_code=404, detail="Το envelope δεν βρέθηκε.")

    if not has_access_to_envelope(db, envelope, current_user):
        raise HTTPException(status_code=403, detail="Δεν έχεις πρόσβαση σε αυτό το envelope.")

    logs = (
        db.query(AuditLog)
        .filter(AuditLog.envelope_id == envelope_id)
        .order_by(AuditLog.created_at.asc())
        .all()
    )

    results = []
    for log in logs:
        user = db.query(User).filter(User.id == log.user_id).first() if log.user_id else None
        results.append({
            "event_type": log.event_type,
            "user_email": user.email if user else None,
            "ip_address": log.ip_address,
            "created_at": log.created_at.isoformat(),
        })

    return {"envelope_id": str(envelope.id), "events": results}
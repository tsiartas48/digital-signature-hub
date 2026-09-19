"""
Δημιουργεί, μία φορά, ένα self-signed X.509 πιστοποιητικό και το ιδιωτικό του
κλειδί (RSA 2048-bit) για χρήση από το pades_signing_service.

ΠΡΟΣΟΧΗ: Πρόκειται για πιστοποιητικό επίδειξης (demo) στο πλαίσιο πτυχιακής
εργασίας. ΔΕΝ εκδίδεται από αναγνωρισμένο πάροχο υπηρεσιών εμπιστοσύνης και
ΔΕΝ είναι eIDAS qualified.

Εκτέλεση (μία φορά, ή όποτε χρειαστεί ανανέωση):
    python -m app.services.generate_self_signed_cert
Καλείται επίσης αυτόματα (lazy) από το pades_signing_service αν λείπουν τα
αρχεία, ώστε η ροή υπογραφής να μη σπάει σε καθαρό περιβάλλον.
"""
import os
import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

CERTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "certs")
PRIVATE_KEY_PATH = os.path.join(CERTS_DIR, "private_key.pem")
CERTIFICATE_PATH = os.path.join(CERTS_DIR, "certificate.pem")

COMMON_NAME = "Digital Signature Hub Demo Certificate"
ORGANIZATIONAL_UNIT = "NOT eIDAS Qualified - Demonstration Only"
VALIDITY_YEARS = 5


def generate_self_signed_certificate() -> None:
    """Δημιουργεί το ζεύγος κλειδιών + self-signed πιστοποιητικό, μόνο αν δεν υπάρχουν ήδη."""
    os.makedirs(CERTS_DIR, exist_ok=True)

    if os.path.exists(PRIVATE_KEY_PATH) and os.path.exists(CERTIFICATE_PATH):
        print("ℹ️  Τα certs/private_key.pem και certs/certificate.pem υπάρχουν ήδη — παραλείπεται.")
        return

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "GR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Digital Signature Hub (Πτυχιακή Εργασία)"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ORGANIZATIONAL_UNIT),
        x509.NameAttribute(NameOID.COMMON_NAME, COMMON_NAME),
    ])

    now = datetime.datetime.now(datetime.timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365 * VALIDITY_YEARS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    with open(PRIVATE_KEY_PATH, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(CERTIFICATE_PATH, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))

    print(f"✅ Δημιουργήθηκε self-signed πιστοποιητικό στο {CERTS_DIR}")
    print(f"   CN = {COMMON_NAME}")
    print(f"   OU = {ORGANIZATIONAL_UNIT}")
    print(f"   Ισχύς: {VALIDITY_YEARS} έτη")


if __name__ == "__main__":
    generate_self_signed_certificate()

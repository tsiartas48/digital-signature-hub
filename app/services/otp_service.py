import random
import hashlib
from datetime import datetime, timedelta


def generate_otp_code() -> str:
    """Δημιουργεί έναν τυχαίο 6ψήφιο κωδικό OTP."""
    return str(random.randint(100000, 999999))


def hash_otp(otp_code: str) -> str:
    """Κάνει hash τον κωδικό OTP πριν αποθηκευτεί στη βάση (για ασφάλεια)."""
    return hashlib.sha256(otp_code.encode()).hexdigest()


def get_otp_expiry() -> datetime:
    """Ο κωδικός OTP λήγει σε 5 λεπτά από τη δημιουργία του."""
    return datetime.utcnow() + timedelta(minutes=5)
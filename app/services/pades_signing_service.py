"""
Εφαρμόζει πραγματική, ενσωματωμένη ψηφιακή υπογραφή PDF κατά το πρότυπο PAdES
(PDF Advanced Electronic Signatures, ETSI EN 319 142), πάνω στο ήδη οπτικά
σφραγισμένο PDF που παράγει το pdf_seal_service.

Το αποτέλεσμα είναι ορατό στο Signature Panel εφαρμογών όπως το Adobe Acrobat
ή το Foxit Reader, και περιλαμβάνει (όποτε είναι εφικτό) RFC 3161
χρονοσήμανση από δημόσιο Timestamp Authority (TSA), αναβαθμίζοντας την
υπογραφή από PAdES-B-B σε PAdES-B-T.

ΠΡΟΣΟΧΗ: Το πιστοποιητικό που χρησιμοποιείται είναι self-signed (βλ.
generate_self_signed_cert.py) — πρόκειται για επίδειξη στο πλαίσιο πτυχιακής
εργασίας και ΔΕΝ αποτελεί qualified πιστοποιητικό κατά το eIDAS.
"""
import logging
import os

from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers, timestamps
from pyhanko.sign.fields import SigSeedSubFilter
from pyhanko.sign.signers import PdfSignatureMetadata

from app.services.generate_self_signed_cert import (
    CERTIFICATE_PATH,
    PRIVATE_KEY_PATH,
    generate_self_signed_certificate,
)

logger = logging.getLogger(__name__)

# Δημόσιοι RFC 3161 TSA servers, με αυτή τη σειρά προτεραιότητας.
TSA_CANDIDATES = [
    "http://timestamp.digicert.com",
    "https://freetsa.org/tsr",
]

SIGNATURE_FIELD_NAME = "DigitalSignatureHubSeal"


def _load_signer() -> signers.SimpleSigner:
    if not (os.path.exists(PRIVATE_KEY_PATH) and os.path.exists(CERTIFICATE_PATH)):
        generate_self_signed_certificate()
    return signers.SimpleSigner.load(
        key_file=PRIVATE_KEY_PATH,
        cert_file=CERTIFICATE_PATH,
    )


def _sign_once(input_pdf_path, output_pdf_path, signer, meta, timestamper):
    with open(input_pdf_path, "rb") as inf:
        writer = IncrementalPdfFileWriter(inf)
        with open(output_pdf_path, "wb") as outf:
            signers.sign_pdf(
                writer,
                signature_meta=meta,
                signer=signer,
                timestamper=timestamper,
                output=outf,
            )


def apply_pades_signature(
    input_pdf_path: str,
    output_pdf_path: str,
    signer_name: str,
    reason: str,
    location: str = "Greece",
) -> str:
    """
    Εφαρμόζει ενσωματωμένη PAdES-B-B ψηφιακή υπογραφή στο input_pdf_path και
    γράφει το αποτέλεσμα στο output_pdf_path. Προσπαθεί επιπλέον να προσθέσει
    RFC 3161 χρονοσήμανση (αναβάθμιση σε PAdES-B-T) δοκιμάζοντας διαδοχικά
    τους διαθέσιμους δημόσιους TSA servers· αν κανένας δεν απαντήσει, γίνεται
    graceful fallback σε απλή PAdES-B-B υπογραφή χωρίς χρονοσήμανση, με σχετικό
    warning log, ΧΩΡΙΣ να μπλοκάρει τη ροή ολοκλήρωσης του envelope.

    input_pdf_path και output_pdf_path πρέπει να είναι διαφορετικά paths.

    Επιστρέφει το output_pdf_path. Σηκώνει exception μόνο αν αποτύχει
    πλήρως και η υπογραφή χωρίς χρονοσήμανση.
    """
    signer = _load_signer()

    meta = PdfSignatureMetadata(
        field_name=SIGNATURE_FIELD_NAME,
        md_algorithm="sha256",
        subfilter=SigSeedSubFilter.PADES,
        reason=reason,
        location=location,
        name=signer_name,
    )

    for tsa_url in TSA_CANDIDATES:
        try:
            timestamper = timestamps.HTTPTimeStamper(url=tsa_url, timeout=8)
            _sign_once(input_pdf_path, output_pdf_path, signer, meta, timestamper)
            logger.info(
                "PAdES-B-T signature applied to %s (timestamp via %s)", output_pdf_path, tsa_url
            )
            return output_pdf_path
        except Exception as exc:
            logger.warning("TSA timestamp attempt failed (%s): %s", tsa_url, exc)

    # Fallback: PAdES-B-B χωρίς χρονοσήμανση (κανένας TSA δεν απάντησε).
    _sign_once(input_pdf_path, output_pdf_path, signer, meta, timestamper=None)
    logger.warning(
        "PAdES-B-B signature applied to %s WITHOUT a timestamp (no TSA reachable).",
        output_pdf_path,
    )
    return output_pdf_path

import os
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from pypdf import PdfReader, PdfWriter

from app.services.pades_signing_service import TSA_CANDIDATES, SIGNATURE_FIELD_NAME

# Προεπιλογή (αν δεν βρεθεί γραμματοσειρά με ελληνικά, θα φαίνονται μαύρα τετράγωνα)
FONT_REGULAR = "Helvetica"
FONT_BOLD = "Helvetica-Bold"


def _register_greek_font():
    """Καταχωρεί γραμματοσειρά που υποστηρίζει ελληνικούς χαρακτήρες (Arial των Windows)."""
    global FONT_REGULAR, FONT_BOLD

    candidates = [
        (r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\arialbd.ttf"),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ]

    for regular_path, bold_path in candidates:
        if os.path.exists(regular_path) and os.path.exists(bold_path):
            try:
                pdfmetrics.registerFont(TTFont("GreekRegular", regular_path))
                pdfmetrics.registerFont(TTFont("GreekBold", bold_path))
                FONT_REGULAR = "GreekRegular"
                FONT_BOLD = "GreekBold"
                return
            except Exception:
                continue


_register_greek_font()

CERTIFICATE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "certs", "certificate.pem"
)


def _load_certificate_info():
    """Διαβάζει τα πραγματικά στοιχεία του X.509 πιστοποιητικού που χρησιμοποιείται
    για την ενσωματωμένη υπογραφή PAdES, ώστε να εμφανίζονται με ακρίβεια στη
    σελίδα τεχνικής επαλήθευσης (αντί για ελεύθερο, χειροκίνητο κείμενο)."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        with open(CERTIFICATE_PATH, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())

        def _attr(oid):
            values = cert.subject.get_attributes_for_oid(oid)
            return values[0].value if values else None

        serial_hex = format(cert.serial_number, "X")
        serial_display = ":".join(serial_hex[i : i + 2] for i in range(0, len(serial_hex), 2))

        return {
            "common_name": _attr(NameOID.COMMON_NAME),
            "organization": _attr(NameOID.ORGANIZATION_NAME),
            "organizational_unit": _attr(NameOID.ORGANIZATIONAL_UNIT_NAME),
            "serial": serial_display,
            "not_valid_before": cert.not_valid_before_utc.strftime("%d/%m/%Y"),
            "not_valid_after": cert.not_valid_after_utc.strftime("%d/%m/%Y"),
        }
    except Exception:
        return None


def _draw_certificate_page(c, envelope, signatures_info, admin_settings=None):
    """Σχεδιάζει μία σελίδα-πιστοποιητικό με τα στοιχεία όλων των υπογραφών."""
    width, height = A4
    y = height - 2.5 * cm

    c.setFont(FONT_BOLD, 16)
    c.drawString(2 * cm, y, "Πιστοποιητικό Ψηφιακής Υπογραφής")
    y -= 1 * cm

    c.setFont(FONT_REGULAR, 10)
    c.drawString(2 * cm, y, f"Envelope: {envelope.title}")
    y -= 0.5 * cm
    c.drawString(2 * cm, y, f"Κωδικός αναφοράς: {envelope.reference_code}")
    y -= 0.5 * cm
    c.drawString(2 * cm, y, f"Envelope ID: {envelope.id}")
    y -= 0.5 * cm
    c.drawString(2 * cm, y, f"Κατάσταση: {envelope.status}")
    y -= 0.5 * cm

    if admin_settings and (admin_settings.certificate_common_name or admin_settings.certificate_organization):
        issuer_bits = [
            admin_settings.certificate_common_name,
            admin_settings.certificate_organization,
            admin_settings.certificate_country,
        ]
        issuer_line = ", ".join(b for b in issuer_bits if b)
        c.drawString(2 * cm, y, f"Εκδότης πιστοποιητικού: {issuer_line}")
        y -= 0.5 * cm

    if admin_settings and admin_settings.timestamp_enabled and admin_settings.tsa_url:
        c.drawString(2 * cm, y, f"Χρονοσήμανση (TSA): {admin_settings.tsa_url}")
        y -= 0.5 * cm

    y -= 0.5 * cm

    c.setStrokeColorRGB(0.6, 0.6, 0.6)
    c.line(2 * cm, y, width - 2 * cm, y)
    y -= 1 * cm

    for info in signatures_info:
        if y < 6 * cm:
            c.showPage()
            y = height - 2.5 * cm
            c.setFont(FONT_REGULAR, 10)

        c.setFont(FONT_BOLD, 12)
        c.drawString(2 * cm, y, info["email"])
        y -= 0.6 * cm

        c.setFont(FONT_REGULAR, 9)
        c.drawString(2 * cm, y, f"Υπέγραψε: {info['signed_at']}")
        y -= 0.45 * cm
        c.drawString(2 * cm, y, f"Επαλήθευση ταυτότητας: {info['verification_method']}")
        y -= 0.45 * cm
        c.drawString(2 * cm, y, f"IP address: {info['ip_address'] or '—'}")
        y -= 0.45 * cm
        c.drawString(2 * cm, y, f"Κρυπτογραφικό seal: {info['signature_hash'][:32]}...")
        y -= 0.45 * cm
        status_text = "Έγκυρη υπογραφή" if info["valid"] else "Μη έγκυρη υπογραφή"
        c.drawString(2 * cm, y, f"Κατάσταση επαλήθευσης: {status_text}")
        y -= 0.7 * cm

        # Εικόνα της υπογραφής (αν υπάρχει, base64 PNG data URL)
        if info.get("signature_image_reader"):
            try:
                c.drawImage(
                    info["signature_image_reader"],
                    2 * cm,
                    y - 2.2 * cm,
                    width=6 * cm,
                    height=2 * cm,
                    preserveAspectRatio=True,
                    mask="auto",
                )
                y -= 2.6 * cm
            except Exception:
                pass

        c.setStrokeColorRGB(0.85, 0.85, 0.85)
        c.line(2 * cm, y, width - 2 * cm, y)
        y -= 1 * cm

    _draw_legal_notice(c, width, y)


def _draw_legal_notice(c, width, y):
    """Προσθέτει επίσημη νομική διατύπωση σχετικά με την ισχύ της ηλεκτρονικής υπογραφής."""
    if y < 4 * cm:
        c.showPage()
        y = A4[1] - 2.5 * cm

    notice_lines = [
        "ΝΟΜΙΚΗ ΣΗΜΕΙΩΣΗ",
        "Το παρόν πιστοποιητικό τεκμηριώνει την πρόθεση δέσμευσης του υπογράφοντος στο",
        "περιεχόμενο του εγγράφου, μέσω στοιχείων ταυτοποίησης (email, δύο ανεξάρτητες",
        "επαληθεύσεις OTP), χρονοσήμανσης και κρυπτογραφικού αποτυπώματος SHA-256 που",
        "συνδέει αδιαίρετα το έγγραφο, τον υπογράφοντα και τη χρονική στιγμή υπογραφής.",
        "Το παρόν έγγραφο φέρει επιπλέον πραγματική, ενσωματωμένη ψηφιακή υπογραφή PDF",
        "κατά το πρότυπο PAdES — βλ. αναλυτικά τεχνικά στοιχεία στην επόμενη σελίδα",
        "«Τεχνική Επαλήθευση Ψηφιακής Υπογραφής».",
        "Το παρόν αποτελεί πιστοποιητικό επίδειξης (demo) στο πλαίσιο πτυχιακής εργασίας",
        "και δεν αποτελεί πιστοποιημένη ηλεκτρονική υπογραφή κατά τον Κανονισμό eIDAS",
        "(ΕΕ) 910/2014, ούτε qualified πιστοποιητικό εκδοθέν από αναγνωρισμένο πάροχο",
        "υπηρεσιών εμπιστοσύνης.",
    ]

    box_height = 0.55 * cm * len(notice_lines) + 0.6 * cm
    box_top = y
    box_bottom = y - box_height

    c.setFillColorRGB(0.98, 0.96, 0.90)
    c.setStrokeColorRGB(0.55, 0.45, 0.20)
    c.setLineWidth(1.1)
    c.rect(2 * cm, box_bottom, width - 4 * cm, box_height, fill=1, stroke=1)
    c.setLineWidth(1)

    text_y = box_top - 0.5 * cm
    c.setFillColorRGB(0.2, 0.2, 0.2)
    for i, line in enumerate(notice_lines):
        c.setFont(FONT_BOLD if i == 0 else FONT_REGULAR, 9)
        c.drawString(2.3 * cm, text_y, line)
        text_y -= 0.5 * cm


def _draw_spec_table(c, width, y, rows, min_y=5 * cm):
    """Σχεδιάζει έναν πίνακα τεχνικών προδιαγραφών (ετικέτα/τιμή) με εναλλασσόμενη
    σκίαση γραμμών, σε στυλ φύλλου τεχνικών χαρακτηριστικών."""
    label_x = 2 * cm
    value_x = 6.4 * cm
    row_height = 0.62 * cm

    for i, (label, value) in enumerate(rows):
        if y < min_y:
            c.showPage()
            y = A4[1] - 2.5 * cm
            c.setFont(FONT_REGULAR, 9)

        if i % 2 == 0:
            c.setFillColorRGB(0.96, 0.97, 0.98)
            c.rect(label_x - 0.2 * cm, y - 0.42 * cm, width - 4 * cm + 0.4 * cm, row_height, fill=1, stroke=0)

        c.setFillColorRGB(0.1, 0.1, 0.1)
        if label:
            c.setFont(FONT_BOLD, 9)
            c.drawString(label_x, y, label)
        c.setFont(FONT_REGULAR, 9)
        c.drawString(value_x, y, value)
        y -= row_height

    return y


def _draw_technical_verification_page(c, admin_settings=None):
    """Ξεχωριστή σελίδα με πλήρη τεχνικά στοιχεία της ενσωματωμένης ψηφιακής
    υπογραφής PDF (PAdES) — διακριτή από την οπτική σφραγίδα, για σκοπούς
    τεχνικής τεκμηρίωσης και επαλήθευσης (π.χ. στο πλαίσιο εξέτασης πτυχιακής
    εργασίας)."""
    width, height = A4
    c.showPage()
    y = height - 2.5 * cm

    c.setFont(FONT_BOLD, 16)
    c.drawString(2 * cm, y, "Τεχνική Επαλήθευση Ψηφιακής Υπογραφής")
    y -= 0.9 * cm

    c.setFont(FONT_REGULAR, 9)
    intro_lines = [
        "Πέραν της οπτικής σφραγίδας στις προηγούμενες σελίδες, το παρόν αρχείο φέρει",
        "πραγματική, ενσωματωμένη ψηφιακή υπογραφή στη δομή του ίδιου του PDF, σύμφωνα με",
        "το πρότυπο PAdES. Η υπογραφή αυτή είναι ελέγξιμη από οποιοδήποτε λογισμικό",
        "ανάγνωσης PDF που υποστηρίζει ψηφιακές υπογραφές (π.χ. Adobe Acrobat Reader,",
        "Foxit PDF Reader), μέσω του Πίνακα Υπογραφών (Signature Panel).",
    ]
    for line in intro_lines:
        c.drawString(2 * cm, y, line)
        y -= 0.42 * cm

    y -= 0.4 * cm
    c.setStrokeColorRGB(0.6, 0.6, 0.6)
    c.line(2 * cm, y, width - 2 * cm, y)
    y -= 0.9 * cm

    cert_info = _load_certificate_info()

    c.setFont(FONT_BOLD, 11)
    c.drawString(2 * cm, y, "Τεχνικά Χαρακτηριστικά Υπογραφής")
    y -= 0.75 * cm

    spec_rows = [
        ("Πρότυπο υπογραφής", "PAdES — PDF Advanced Electronic Signatures (ETSI EN 319 142)"),
        ("Επίπεδο συμμόρφωσης", "PAdES-B-T (Basic + RFC 3161 χρονοσήμανση) όταν υπάρχει σύνδεση,"),
        ("", "με αυτόματο fallback σε PAdES-B-B αν δεν απαντήσει κανένας TSA server"),
        ("Μορφή υπογραφής", f"CAdES detached (CMS/PKCS#7) — πεδίο: {SIGNATURE_FIELD_NAME}"),
        ("Αλγόριθμος hashing", "SHA-256"),
        ("Τύπος πιστοποιητικού", "X.509, RSA 2048-bit, self-signed"),
    ]
    if cert_info:
        spec_rows.extend([
            ("Common Name (CN)", cert_info["common_name"] or "—"),
            ("Organization (O)", cert_info["organization"] or "—"),
            ("Organizational Unit (OU)", cert_info["organizational_unit"] or "—"),
            ("Serial Number", cert_info["serial"] or "—"),
            ("Ισχύς πιστοποιητικού", f"{cert_info['not_valid_before']} έως {cert_info['not_valid_after']}"),
        ])
    spec_rows.append(("Timestamp Authority (TSA)", " / ".join(TSA_CANDIDATES)))
    spec_rows.append(("Βιβλιοθήκη υλοποίησης", "pyHanko (ανοιχτού κώδικα, Python)"))

    y = _draw_spec_table(c, width, y, spec_rows)

    y -= 0.5 * cm
    c.setStrokeColorRGB(0.6, 0.6, 0.6)
    c.line(2 * cm, y, width - 2 * cm, y)
    y -= 0.9 * cm

    if y < 6 * cm:
        c.showPage()
        y = height - 2.5 * cm

    c.setFont(FONT_BOLD, 11)
    c.drawString(2 * cm, y, "Οδηγίες Επαλήθευσης")
    y -= 0.65 * cm

    steps = [
        "1. Ανοίξτε το αρχείο σε Adobe Acrobat Reader ή Foxit PDF Reader.",
        "2. Μεταβείτε στον Πίνακα Υπογραφών (Signature Panel / καρτέλα «Signatures»).",
        f"3. Θα εμφανιστεί το πεδίο υπογραφής «{SIGNATURE_FIELD_NAME}», με τα στοιχεία του",
        "     πιστοποιητικού, την ώρα υπογραφής και (εφόσον υπήρξε σύνδεση) την",
        "     επικυρωμένη χρονοσήμανση από τον Timestamp Authority server.",
        "4. Το Acrobat θα επισημάνει το πιστοποιητικό ως μη έμπιστο («not trusted»),",
        "     καθώς πρόκειται για self-signed πιστοποιητικό επίδειξης και όχι",
        "     πιστοποιητικό αναγνωρισμένου παρόχου εμπιστοσύνης — αυτό είναι αναμενόμενο",
        "     και δεν υποδηλώνει πρόβλημα στην ακεραιότητα του εγγράφου.",
    ]
    c.setFont(FONT_REGULAR, 9)
    for line in steps:
        c.drawString(2 * cm, y, line)
        y -= 0.42 * cm

    y -= 0.5 * cm
    _draw_disclaimer_box(c, width, y)


def _draw_disclaimer_box(c, width, y):
    """Επίσημο πλαίσιο αποποίησης ευθύνης σχετικά με τη μη-eIDAS φύση του
    πιστοποιητικού, στο κάτω μέρος της σελίδας τεχνικής επαλήθευσης."""
    if y < 4 * cm:
        c.showPage()
        y = A4[1] - 2.5 * cm

    disclaimer_lines = [
        "ΑΠΟΠΟΙΗΣΗ ΕΥΘΥΝΗΣ",
        "Το πιστοποιητικό που χρησιμοποιήθηκε για την ενσωματωμένη ψηφιακή υπογραφή",
        "PAdES είναι self-signed πιστοποιητικό επίδειξης, το οποίο δημιουργήθηκε από το",
        "ίδιο το σύστημα Digital Signature Hub στο πλαίσιο πτυχιακής εργασίας. ΔΕΝ έχει",
        "εκδοθεί από αναγνωρισμένο πάροχο υπηρεσιών εμπιστοσύνης (Qualified Trust",
        "Service Provider) και ΔΕΝ αποτελεί qualified πιστοποιητικό κατά τον Κανονισμό",
        "eIDAS (ΕΕ) 910/2014. Η τεχνική εγκυρότητα της υπογραφής (ακεραιότητα εγγράφου,",
        "χρονοσήμανση) είναι πλήρως επαληθεύσιμη, χωρίς όμως να προσδίδει το ανώτατο",
        "νομικό επίπεδο ισχύος («qualified electronic signature») που προβλέπει ο",
        "Κανονισμός.",
    ]

    box_height = 0.5 * cm * len(disclaimer_lines) + 0.6 * cm
    box_top = y
    box_bottom = y - box_height

    c.setFillColorRGB(0.98, 0.96, 0.90)
    c.setStrokeColorRGB(0.55, 0.45, 0.20)
    c.setLineWidth(1.1)
    c.rect(2 * cm, box_bottom, width - 4 * cm, box_height, fill=1, stroke=1)
    c.setLineWidth(1)

    text_y = box_top - 0.5 * cm
    c.setFillColorRGB(0.2, 0.2, 0.2)
    for i, line in enumerate(disclaimer_lines):
        c.setFont(FONT_BOLD if i == 0 else FONT_REGULAR, 8.5)
        c.drawString(2.3 * cm, text_y, line)
        text_y -= 0.45 * cm


def create_sealed_pdf(original_file_path: str, envelope, signatures_info: list, output_path: str, admin_settings=None):
    """
    Δημιουργεί αντίγραφο του PDF με μία επιπλέον σελίδα-πιστοποιητικό
    στο τέλος, που περιέχει τα στοιχεία όλων των υπογραφών (ορατή σφραγίδα).
    """
    # 1. Δημιουργία της σελίδας πιστοποιητικού (+ σελίδας τεχνικής επαλήθευσης) σε μνήμη
    cert_buffer = BytesIO()
    c = canvas.Canvas(cert_buffer, pagesize=A4)
    _draw_certificate_page(c, envelope, signatures_info, admin_settings)
    _draw_technical_verification_page(c, admin_settings)
    c.save()
    cert_buffer.seek(0)

    cert_reader = PdfReader(cert_buffer)

    # 2. Άνοιγμα του πρωτότυπου PDF και συνένωση με τη νέα σελίδα
    writer = PdfWriter()

    if original_file_path.lower().endswith(".pdf") and os.path.exists(original_file_path):
        original_reader = PdfReader(original_file_path)
        for page in original_reader.pages:
            writer.add_page(page)

    for page in cert_reader.pages:
        writer.add_page(page)

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "wb") as f:
        writer.write(f)

    return output_path
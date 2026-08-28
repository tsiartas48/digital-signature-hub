import os
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from pypdf import PdfReader, PdfWriter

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


def _draw_certificate_page(c, envelope, signatures_info):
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
    y -= 1 * cm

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
    """Προσθέτει νομική διατύπωση σχετικά με την ισχύ της ηλεκτρονικής υπογραφής."""
    if y < 4 * cm:
        c.showPage()
        y = A4[1] - 2.5 * cm

    notice_lines = [
        "Νομική Σημείωση:",
        "Το παρόν πιστοποιητικό αποτελεί απόδειξη πρόθεσης δέσμευσης του υπογράφοντος",
        "στο περιεχόμενο του υπογεγραμμένου εγγράφου. Η ηλεκτρονική υπογραφή τεκμηριώνεται",
        "με στοιχεία ταυτοποίησης (email, OTP επαλήθευση), χρονοσήμανση και κρυπτογραφικό",
        "αποτύπωμα (SHA-256) που συνδέει το έγγραφο, τον υπογράφοντα και τη χρονική στιγμή",
        "υπογραφής. Το παρόν αποτελεί πιστοποιητικό επίδειξης (demo) στο πλαίσιο πτυχιακής",
        "εργασίας και δεν αποτελεί πιστοποιημένη ηλεκτρονική υπογραφή κατά τον Κανονισμό",
        "eIDAS (ΕΕ) 910/2014.",
    ]

    box_height = 0.55 * cm * len(notice_lines) + 0.6 * cm
    box_top = y
    box_bottom = y - box_height

    c.setFillColorRGB(0.98, 0.96, 0.90)
    c.setStrokeColorRGB(0.75, 0.65, 0.40)
    c.rect(2 * cm, box_bottom, width - 4 * cm, box_height, fill=1, stroke=1)

    text_y = box_top - 0.5 * cm
    c.setFillColorRGB(0.2, 0.2, 0.2)
    for i, line in enumerate(notice_lines):
        c.setFont(FONT_BOLD if i == 0 else FONT_REGULAR, 9)
        c.drawString(2.3 * cm, text_y, line)
        text_y -= 0.5 * cm


def create_sealed_pdf(original_file_path: str, envelope, signatures_info: list, output_path: str):
    """
    Δημιουργεί αντίγραφο του PDF με μία επιπλέον σελίδα-πιστοποιητικό
    στο τέλος, που περιέχει τα στοιχεία όλων των υπογραφών (ορατή σφραγίδα).
    """
    # 1. Δημιουργία της σελίδας πιστοποιητικού σε μνήμη
    cert_buffer = BytesIO()
    c = canvas.Canvas(cert_buffer, pagesize=A4)
    _draw_certificate_page(c, envelope, signatures_info)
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
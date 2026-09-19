"""
Προσθέτει, χωρίς απώλεια δεδομένων, τα νέα στοιχεία σχήματος που χρειάζονται
για τη διαχείριση πελατών/χρηστών και τις ρυθμίσεις χρονοσήμανσης/πιστοποιητικού:
  - users.is_active
  - envelopes.customer_id (+ FK)
  - πίνακες customers, admin_settings (μέσω Base.metadata.create_all)

Ασφαλές να τρέξει πολλές φορές (idempotent) — δεν διαγράφει τίποτα.
"""
from sqlalchemy import text
from app.core.database import Base, engine
from app.models import models  # noqa: F401  (φορτώνει όλα τα models πριν το create_all)

with engine.begin() as conn:
    conn.execute(text("""
        IF COL_LENGTH('users', 'is_active') IS NULL
            ALTER TABLE users ADD is_active BIT NOT NULL DEFAULT 1;
    """))
    print("✅ users.is_active OK")

# Δημιουργεί τους πίνακες customers / admin_settings αν δεν υπάρχουν ήδη
# (δεν πειράζει υπάρχοντες πίνακες).
Base.metadata.create_all(bind=engine)
print("✅ Πίνακες customers / admin_settings OK")

with engine.begin() as conn:
    conn.execute(text("""
        IF COL_LENGTH('envelopes', 'customer_id') IS NULL
            ALTER TABLE envelopes ADD customer_id UNIQUEIDENTIFIER NULL;
    """))
    conn.execute(text("""
        IF NOT EXISTS (
            SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_envelopes_customer_id'
        )
            ALTER TABLE envelopes
            ADD CONSTRAINT FK_envelopes_customer_id
            FOREIGN KEY (customer_id) REFERENCES customers(id);
    """))
    print("✅ envelopes.customer_id OK")

print("✅ Migration ολοκληρώθηκε επιτυχώς.")

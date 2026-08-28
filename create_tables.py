from app.core.database import Base, engine
from app.models import models  # σιγουρεύει ότι όλα τα models έχουν φορτωθεί

Base.metadata.create_all(bind=engine)
print("✅ Όλοι οι πίνακες δημιουργήθηκαν επιτυχώς στη βάση 'signature'!")
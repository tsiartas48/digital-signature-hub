from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.models import User
from app.services.security_service import decode_token

security_scheme = HTTPBearer()


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
    db: Session = Depends(get_db),
) -> User:
    token = credentials.credentials
    try:
        payload = decode_token(token)
        user_id = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Μη έγκυρο token.")
    except Exception:
        raise HTTPException(status_code=401, detail="Το token έληξε ή είναι μη έγκυρο.")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Ο χρήστης δεν βρέθηκε.")
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "company_admin":
        raise HTTPException(status_code=403, detail="Μόνο η εταιρία (admin) έχει πρόσβαση.")
    return current_user
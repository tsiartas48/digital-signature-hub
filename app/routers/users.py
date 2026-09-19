from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.auth_deps import require_admin
from app.models.models import User
from app.schemas.schemas import UserAdminCreate, UserAdminUpdate, UserResponse
from app.services.security_service import hash_password

router = APIRouter(prefix="/users", tags=["Users"])


@router.get("/", response_model=list[UserResponse])
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    return db.query(User).order_by(User.created_at.desc()).all()


@router.post("/", response_model=UserResponse)
def create_user(
    data: UserAdminCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    existing_user = db.query(User).filter(User.email == data.email).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Το email χρησιμοποιείται ήδη.")

    if data.role not in ("signer", "company_admin"):
        raise HTTPException(status_code=400, detail="Μη έγκυρος ρόλος.")

    new_user = User(
        email=data.email,
        password_hash=hash_password(data.password),
        phone_number=data.phone_number,
        role=data.role,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@router.put("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: str,
    data: UserAdminUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Ο χρήστης δεν βρέθηκε.")

    if data.role is not None and data.role not in ("signer", "company_admin"):
        raise HTTPException(status_code=400, detail="Μη έγκυρος ρόλος.")

    if data.is_active is False and user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Δεν μπορείς να απενεργοποιήσεις τον εαυτό σου.")

    updates = data.model_dump(exclude_unset=True, exclude={"password"})
    for field, value in updates.items():
        setattr(user, field, value)

    if data.password:
        user.password_hash = hash_password(data.password)

    db.commit()
    db.refresh(user)
    return user

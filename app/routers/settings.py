from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.auth_deps import require_admin
from app.models.models import User, AdminSettings
from app.schemas.schemas import AdminSettingsUpdate, AdminSettingsResponse

router = APIRouter(prefix="/settings", tags=["Settings"])


def _get_or_create_settings(db: Session) -> AdminSettings:
    settings_row = db.query(AdminSettings).first()
    if not settings_row:
        settings_row = AdminSettings()
        db.add(settings_row)
        db.commit()
        db.refresh(settings_row)
    return settings_row


@router.get("/", response_model=AdminSettingsResponse)
def get_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    return _get_or_create_settings(db)


@router.put("/", response_model=AdminSettingsResponse)
def update_settings(
    data: AdminSettingsUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    settings_row = _get_or_create_settings(db)

    updates = data.model_dump(exclude_unset=True)
    # Κενό string στο TSA password σημαίνει "μην το αλλάξεις" (δεν το επιστρέφουμε ποτέ στο frontend)
    if "tsa_password" in updates and not updates["tsa_password"]:
        updates.pop("tsa_password")

    for field, value in updates.items():
        setattr(settings_row, field, value)

    db.commit()
    db.refresh(settings_row)
    return settings_row

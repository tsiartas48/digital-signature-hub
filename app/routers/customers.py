from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.auth_deps import require_admin
from app.models.models import User, Customer
from app.schemas.schemas import CustomerCreate, CustomerUpdate, CustomerResponse

router = APIRouter(prefix="/customers", tags=["Customers"])


@router.post("/", response_model=CustomerResponse)
def create_customer(
    data: CustomerCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    customer = Customer(created_by=current_user.id, **data.model_dump())
    db.add(customer)
    db.commit()
    db.refresh(customer)
    return customer


@router.get("/", response_model=list[CustomerResponse])
def list_customers(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    return (
        db.query(Customer)
        .filter(Customer.created_by == current_user.id)
        .order_by(Customer.name.asc())
        .all()
    )


@router.get("/{customer_id}", response_model=CustomerResponse)
def get_customer(
    customer_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    customer = (
        db.query(Customer)
        .filter(Customer.id == customer_id, Customer.created_by == current_user.id)
        .first()
    )
    if not customer:
        raise HTTPException(status_code=404, detail="Ο πελάτης δεν βρέθηκε.")
    return customer


@router.put("/{customer_id}", response_model=CustomerResponse)
def update_customer(
    customer_id: str,
    data: CustomerUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    customer = (
        db.query(Customer)
        .filter(Customer.id == customer_id, Customer.created_by == current_user.id)
        .first()
    )
    if not customer:
        raise HTTPException(status_code=404, detail="Ο πελάτης δεν βρέθηκε.")

    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(customer, field, value)

    db.commit()
    db.refresh(customer)
    return customer


@router.delete("/{customer_id}")
def deactivate_customer(
    customer_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    customer = (
        db.query(Customer)
        .filter(Customer.id == customer_id, Customer.created_by == current_user.id)
        .first()
    )
    if not customer:
        raise HTTPException(status_code=404, detail="Ο πελάτης δεν βρέθηκε.")

    customer.is_active = False
    db.commit()
    return {"message": "Ο πελάτης απενεργοποιήθηκε."}

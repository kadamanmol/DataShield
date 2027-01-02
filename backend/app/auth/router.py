import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.auth.models import User
from app.auth.schemas import LoginRequest, RegisterRequest, TokenResponse, UserOut
from app.auth.security import create_access_token, hash_password, verify_password
from app.auth.throttle import LoginAttempt, limit_registration
from app.config import get_settings
from app.database.session import get_db

log = logging.getLogger("datashield.auth")
router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> User:
    if not get_settings().allow_self_registration:
        raise HTTPException(403, "Self-registration is disabled")
    limit_registration(request)
    user = User(
        email=body.email, password_hash=hash_password(body.password), full_name=body.full_name
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An account with this email already exists") from None
    return user


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    attempt = LoginAttempt(request, body.email)  # 429 before any lookup or password hashing
    try:
        user = db.execute(select(User).where(User.email == body.email)).scalar_one_or_none()
        ok = verify_password(user.password_hash if user else None, body.password)
    except Exception:
        attempt.cancel()
        raise
    if not (ok and user and user.is_active):
        log.info("login failed")  # never log the email/password here
        raise HTTPException(401, "Invalid email or password")
    attempt.succeeded()
    token, ttl = create_access_token(user.id)
    return TokenResponse(access_token=token, expires_in=ttl)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.database.session import db_session, log_audit_event, utc_now_iso
from app.schemas.api_schemas import (
    AuthResponse,
    UserLoginRequest,
    UserProfile,
    UserRegisterRequest,
)
from app.security.auth import (
    create_access_token,
    get_client_ip,
    get_current_user,
    hash_password,
    verify_password,
)
from app.security.rate_limit import SlidingWindowRateLimiter

router = APIRouter(prefix="/auth", tags=["Authentication"])
_auth_limiter = SlidingWindowRateLimiter(max_requests=25, window_seconds=60)


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(payload: UserRegisterRequest, request: Request) -> AuthResponse:
    _auth_limiter.check(f"reg:{get_client_ip(request)}")
    username = payload.username.strip()
    email = payload.email.strip().lower()

    with db_session() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (username, email),
        ).fetchone()
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with that username or email already exists.",
            )

        user_id = uuid.uuid4().hex
        pw_hash, pw_salt = hash_password(payload.password)
        created_at = utc_now_iso()
        conn.execute(
            """
            INSERT INTO users (id, username, email, password_hash, password_salt, role, created_at)
            VALUES (?, ?, ?, ?, ?, 'analyst', ?)
            """,
            (user_id, username, email, pw_hash, pw_salt, created_at),
        )

    log_audit_event("auth.register", user_id=user_id, resource_type="user", resource_id=user_id, ip_address=get_client_ip(request))
    token = create_access_token(user_id, username, "analyst")
    return AuthResponse(
        access_token=token,
        user=UserProfile(id=user_id, username=username, email=email, role="analyst", created_at=created_at),
    )


@router.post("/login", response_model=AuthResponse)
def login(payload: UserLoginRequest, request: Request) -> AuthResponse:
    _auth_limiter.check(f"login:{get_client_ip(request)}")
    identifier = payload.identifier.strip()

    with db_session() as conn:
        row = conn.execute(
            "SELECT id, username, email, password_hash, password_salt, role, created_at FROM users WHERE username = ? OR email = ?",
            (identifier, identifier.lower()),
        ).fetchone()

    if row is None or not verify_password(payload.password, row["password_hash"], row["password_salt"]):
        log_audit_event("auth.login_failed", ip_address=get_client_ip(request), details={"identifier": identifier[:40]})
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
        )

    log_audit_event("auth.login", user_id=row["id"], resource_type="user", resource_id=row["id"], ip_address=get_client_ip(request))
    token = create_access_token(row["id"], row["username"], row["role"])
    return AuthResponse(
        access_token=token,
        user=UserProfile(
            id=row["id"],
            username=row["username"],
            email=row["email"],
            role=row["role"],
            created_at=row["created_at"],
        ),
    )


@router.get("/me", response_model=UserProfile)
def me(current_user: dict = Depends(get_current_user)) -> UserProfile:
    return UserProfile(**current_user)

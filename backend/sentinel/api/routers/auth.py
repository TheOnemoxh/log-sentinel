from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import func, select

from sentinel.api.deps import AdminUser, CurrentUser, RedisDep, SessionDep, rate_limit
from sentinel.models import User
from sentinel.schemas import LoginIn, TokenOut, UserIn, UserOut
from sentinel.security import DUMMY_HASH, create_access_token, hash_secret, verify_secret

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenOut)
async def login(body: LoginIn, request: Request, session: SessionDep, redis: RedisDep) -> TokenOut:
    client = request.client.host if request.client else "unknown"
    await rate_limit(redis, f"login:{client}", limit=10)
    user = await session.scalar(select(User).where(func.lower(User.email) == body.email.lower()))
    valid = verify_secret(user.password_hash if user else DUMMY_HASH, body.password)
    if user is None or not valid or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    return TokenOut(
        access_token=create_access_token(user.id, user.role), user=UserOut.model_validate(user)
    )


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUser) -> User:
    return user


users = APIRouter(prefix="/users", tags=["users"])


@users.get("", response_model=list[UserOut])
async def list_users(session: SessionDep, _: CurrentUser) -> list[User]:
    return list(await session.scalars(select(User).where(User.is_active).order_by(User.name)))


@users.post("", response_model=UserOut, status_code=201)
async def create_user(body: UserIn, session: SessionDep, _: AdminUser) -> User:
    exists = await session.scalar(select(User).where(func.lower(User.email) == body.email.lower()))
    if exists:
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")
    user = User(
        email=body.email.lower(),
        name=body.name,
        password_hash=hash_secret(body.password),
        role=body.role,
    )
    session.add(user)
    await session.commit()
    return user

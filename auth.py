import os
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from jose import jwt, JWTError
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")  # FIX: era "token", la ruta real es /login

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def obtener_usuario_actual(token: str = Depends(oauth2_scheme)):
    try:
        payload = verificar_token(token)
    except ValueError:
        raise HTTPException(
            status_code=401,
            detail="Token inválido o expirado",
            headers={"WWW-Authenticate": "Bearer"}  # FIX: era "header" (sin 's')
        )
    return payload


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def crear_token(data: dict) -> str:
    datos_a_modificar = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    datos_a_modificar.update({"exp": expire})
    token = jwt.encode(datos_a_modificar, SECRET_KEY, algorithm=ALGORITHM)
    return token


def verificar_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        raise ValueError("Token inválido o expirado")  # FIX: antes hacía "return ValueError(...)" y nunca se lanzaba
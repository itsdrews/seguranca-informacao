import base64
import binascii
import secrets
from datetime import datetime

from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from database import get_db
from history_store import clear_user_history
from models.user_public_key_model import UserPublicKeyModel
from redis_client import clear_offline_messages, redis_client
from schemas import ChallengeRequest, ChallengeResponse, TokenResponse, VerifyRequest
from security_log import log_denied


router = APIRouter(prefix="/auth", tags=["auth"])

NONCE_BYTES = 32
NONCE_TTL = 60
SESSION_TTL = 3600
CONTEXT = b"vorcar-auth-v1|"


def challenge_message(user_id: str, nonce: bytes) -> bytes:
    return CONTEXT + user_id.encode("utf-8") + b"|" + nonce


_bearer = HTTPBearer(auto_error=False)


def user_from_token(token: str | None) -> str | None:
    if not token:
        return None
    return redis_client.get(f"auth:session:{token}")


def get_current_user(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> str:
    user_id = user_from_token(credentials.credentials if credentials else None)
    if user_id is None:
        log_denied("TOKEN RECUSADO", [
            f"Rota      : {request.method} {request.url.path}",
            "Motivo    : " + ("token ausente" if credentials is None
                              else "token inválido ou expirado"),
            "Resultado : HTTP 401",
        ])
        raise HTTPException(
            status_code=401,
            detail="Token ausente, inválido ou expirado",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user_id


def get_optional_user(
        credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> str | None:
    return user_from_token(credentials.credentials if credentials else None)


# ----- Routes -----
@router.post("/challenge", response_model=ChallengeResponse)
def create_challenge(body: ChallengeRequest):
    nonce = secrets.token_bytes(NONCE_BYTES)   # CSPRNG (nunca use random)

    # Chave = o próprio nonce; valor = para quem ele foi emitido.
    # O TTL do Redis cuida da expiração de 60 s.
    redis_client.set(f"auth:nonce:{nonce.hex()}", body.user_id, ex=NONCE_TTL, nx=True)

    now = datetime.now().strftime("%H:%M:%S")
    print("\n" + "=" * 60)
    print(f"🎲 [{now}] [DESAFIO EMITIDO] para '{body.user_id}'")
    print(f" ├─ Nonce    : {NONCE_BYTES} bytes aleatórios ({nonce.hex()[:16]}...)")
    print(f" └─ Validade : {NONCE_TTL} s, uso único")
    print("=" * 60 + "\n")

    return ChallengeResponse(
        nonce=base64.b64encode(nonce).decode("ascii"),
        expires_in=NONCE_TTL,
    )


@router.post("/verify", response_model=TokenResponse)
def verify_challenge(body: VerifyRequest, db: Session = Depends(get_db)):
    def fail(motivo: str) -> HTTPException:
        # Mesma resposta genérica ao cliente; o motivo real fica só no log
        log_denied("AUTENTICAÇÃO FALHOU", [
            f"Usuário   : '{body.user_id}'",
            f"Motivo    : {motivo}",
            "Resultado : HTTP 401, nenhum token emitido",
        ])
        return HTTPException(status_code=401, detail="Desafio inválido ou assinatura incorreta")

    try:
        nonce = base64.b64decode(body.nonce, validate=True)
        signature = base64.b64decode(body.signature, validate=True)
    except binascii.Error:
        raise fail("nonce ou assinatura com base64 malformado")
    if len(nonce) != NONCE_BYTES or len(signature) != 64:
        raise fail("tamanho de nonce ou de assinatura inválido")

    owner = redis_client.getdel(f"auth:nonce:{nonce.hex()}")
    if owner is None:
        raise fail("desafio expirado, inexistente ou JÁ USADO (replay de login)")
    if owner != body.user_id:
        raise fail(f"desafio emitido para '{owner}', não para '{body.user_id}'")

    record = (
        db.query(UserPublicKeyModel)
        .filter(UserPublicKeyModel.user_id == body.user_id)
        .first()
    )
    if record is None or record.sign_public_key is None:
        raise fail("usuário sem chave de assinatura cadastrada")

    try:
        verifier = DSS.new(ECC.import_key(record.sign_public_key), "fips-186-3")
        verifier.verify(SHA256.new(challenge_message(body.user_id, nonce)), signature)
    except ValueError:
        raise fail("assinatura ECDSA NÃO confere com a chave pública cadastrada")
    token = secrets.token_urlsafe(32)
    redis_client.set(f"auth:session:{token}", body.user_id, ex=SESSION_TTL)

    now = datetime.now().strftime("%H:%M:%S")
    print("\n" + "=" * 60)
    print(f"✅ [{now}] [AUTENTICADO] '{body.user_id}' provou posse da chave privada ECDSA")
    print(" ├─ Assinatura verificada com a sign_public_key depositada")
    print(f" └─ Token de sessão emitido (válido por {SESSION_TTL} s)")
    print("=" * 60 + "\n")

    return TokenResponse(access_token=token, expires_in=SESSION_TTL)


@router.post("/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    user_id: str = Depends(get_current_user),
):
    redis_client.delete(f"auth:session:{credentials.credentials}")   # revoga o token
    clear_user_history(user_id)
    clear_offline_messages(user_id)
    return {"status": "success", "message": "Sessão encerrada; histórico e pendências apagados."}
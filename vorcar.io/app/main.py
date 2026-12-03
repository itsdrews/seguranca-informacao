
from contextlib import asynccontextmanager
from datetime import datetime
import os

import base64

import authority
from database import Base, SessionLocal, engine
from fastapi import FastAPI, Request
from sqlalchemy import inspect, text
from fastapi.middleware.cors import CORSMiddleware
from redis_client import check_redis_connection
from routers.auth_router import router as auth_router
from routers.keys_router import router as keys_router
from routers.messages_router import router as messages_router
from routers.websockets_router import router as websockets_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Evento de Inicialização (Startup)
    print("🔍 Verificando conexão com o Redis...")

    if not check_redis_connection():
        raise RuntimeError(
            "❌ [ERRO CRÍTICO] Não foi possível conectar ao Redis na porta 6379."
            " Certifique-se de que o container Docker está em execução!"
        )

    print("✅ Conexão com Redis estabelecida com sucesso!")

    # create_all não altera tabelas existentes:
    #  - banco anterior ao desafio-resposta (sem sign_public_key) vira backup;
    #  - banco sem as colunas da pré-chave (R7) recebe as colunas novas.
    _backup_legacy_database()

    # Cria tabelas no SQLite se necessário
    Base.metadata.create_all(bind=engine)

    # Autoridade que certifica as chaves dos usuários (sem verificação manual)
    authority.load_or_create()
    _certify_existing_users()

    yield

    # Evento de Encerramento (Shutdown)
    print("🛑 Encerrando aplicação...")


# Colunas opcionais acrescentadas depois do desafio-resposta: dá para
# incluí-las sem perder os usuários cadastrados
OPTIONAL_COLUMNS = {
    "prekey_public": "BLOB",
    "prekey_id": "INTEGER",
    "prekey_signature": "BLOB",
    "key_certificate": "BLOB",
    "certified_at": "INTEGER",
}


def _backup_legacy_database() -> None:
    inspector = inspect(engine)
    if not inspector.has_table("public_keys"):
        return
    columns = {c["name"] for c in inspector.get_columns("public_keys")}

    if "sign_public_key" not in columns:
        db_path = engine.url.database
        engine.dispose()
        backup = f"{db_path}.legado-{datetime.now():%Y%m%d-%H%M%S}"
        os.replace(db_path, backup)
        print("⚠️  [BANCO ANTIGO] public_keys sem a coluna sign_public_key")
        print(f"   ├─ Backup salvo em: {backup}")
        print("   └─ Novo banco criado: os usuários precisam se cadastrar novamente")
        return

    missing = [c for c in OPTIONAL_COLUMNS if c not in columns]
    if missing:
        with engine.begin() as conn:
            for column in missing:
                conn.execute(text(
                    f"ALTER TABLE public_keys ADD COLUMN {column} {OPTIONAL_COLUMNS[column]}"
                ))
        print(f"🔧 [BANCO ATUALIZADO] colunas adicionadas: {', '.join(missing)}")
        print("   └─ Pré-chaves são publicadas no próximo login; certificados emitidos a seguir")


def _certify_existing_users() -> None:
    """Certificados na inicialização.

    - Usuário sem certificado (cadastrado antes da autoridade existir): emite.
    - Certificado que NÃO confere com a autoridade atual: só avisa. Re-certificar
      sozinho "legitimaria" chaves trocadas direto no banco. Se a chave da
      autoridade foi perdida de propósito, o administrador pode re-certificar
      todos com VORCAR_RECERTIFICAR=1.
    """
    from crypto.protocol import ecdsa_verify, key_certificate_message
    from models.user_public_key_model import UserPublicKeyModel

    recertificar = os.environ.get("VORCAR_RECERTIFICAR") == "1"
    db = SessionLocal()
    try:
        records = (
            db.query(UserPublicKeyModel)
            .filter(UserPublicKeyModel.sign_public_key.isnot(None))
            .all()
        )
        emitidos, invalidos = [], []
        for record in records:
            valido = record.key_certificate is not None and ecdsa_verify(
                authority.public_der(),
                key_certificate_message(record.user_id, record.public_key,
                                        record.sign_public_key, record.certified_at or 0),
                record.key_certificate,
            )
            if record.key_certificate is None or (not valido and recertificar):
                record.key_certificate, record.certified_at = authority.issue(
                    record.user_id, record.public_key, record.sign_public_key
                )
                emitidos.append(record.user_id)
            elif not valido:
                invalidos.append(record.user_id)
        if emitidos:
            db.commit()
            print(f"🏛️  [AUTORIDADE] certificados emitidos para {len(emitidos)} usuário(s): "
                  f"{', '.join(emitidos)}")
        if invalidos:
            print(f"⚠️  [AUTORIDADE] {len(invalidos)} certificado(s) NÃO conferem com a "
                  f"autoridade atual: {', '.join(invalidos)}")
            print("   ├─ Os clientes vão recusar essas chaves (banco adulterado ou a chave")
            print("   │  server_authority.pem foi trocada/perdida)")
            print("   └─ Se a troca da autoridade foi intencional: reinicie com VORCAR_RECERTIFICAR=1")
    finally:
        db.close()


app = FastAPI(
    title="Chaves Persistentes & Fila de Mensagens Redis - Chat E2E",
    lifespan=lifespan
)

# Permite requisições do frontend React (HTTPS com o certificado do mkcert;
# as origens http:// ficam para quem roda sem TLS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://localhost:5173",
        "https://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

# Registra as rotas do backend
app.include_router(auth_router)
app.include_router(keys_router)
app.include_router(messages_router)
app.include_router(websockets_router)


@app.get("/authority")
def get_authority():
    """Chave pública da autoridade que certifica as chaves dos usuários.

    O cliente confia nela porque a obtém por HTTPS, com o certificado TLS do
    servidor verificado (CA do mkcert).
    """
    return {
        "public_key": base64.b64encode(authority.public_der()).decode("ascii"),
        "fingerprint": authority.fingerprint(),
    }


@app.get("/")
def root(request: Request):
    return {
        "status": "API operando com SQLite e Redis",
        "transporte": "TLS (https/wss)" if request.url.scheme == "https"
        else "SEM TLS (http/ws): token e metadados trafegam em claro",
    }

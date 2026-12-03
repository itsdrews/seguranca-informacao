
from contextlib import asynccontextmanager
from datetime import datetime
import os

from database import Base, engine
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

    yield

    # Evento de Encerramento (Shutdown)
    print("🛑 Encerrando aplicação...")


PREKEY_COLUMNS = {
    "prekey_public": "BLOB",
    "prekey_id": "INTEGER",
    "prekey_signature": "BLOB",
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

    # Colunas da pré-chave (R7) são opcionais: dá para acrescentar sem perder dados
    missing = [c for c in PREKEY_COLUMNS if c not in columns]
    if missing:
        with engine.begin() as conn:
            for column in missing:
                conn.execute(text(
                    f"ALTER TABLE public_keys ADD COLUMN {column} {PREKEY_COLUMNS[column]}"
                ))
        print(f"🔧 [BANCO ATUALIZADO] colunas adicionadas: {', '.join(missing)}")
        print("   └─ Cada usuário publica a sua pré-chave no próximo login")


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


@app.get("/")
def root(request: Request):
    return {
        "status": "API operando com SQLite e Redis",
        "transporte": "TLS (https/wss)" if request.url.scheme == "https"
        else "SEM TLS (http/ws): token e metadados trafegam em claro",
    }

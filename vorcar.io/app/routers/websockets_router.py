
import asyncio
from datetime import datetime, timezone
import json

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from redis_client import pop_offline_messages, push_offline_message
from routers.auth_router import user_from_token
from security_log import log_denied

router = APIRouter(prefix="/ws", tags=["websocket"])

AUTH_TIMEOUT = 5


class ConnectionManager:

    def __init__(self):
        self.active_connections: dict[str, WebSocket] = {}

    def is_user_connected(self, user_id: str) -> bool:
        return user_id in self.active_connections

    def register(self, user_id: str, websocket: WebSocket):
        self.active_connections[user_id] = websocket

    def disconnect(self, user_id: str, websocket: WebSocket):
        if self.active_connections.get(user_id) == websocket:
            del self.active_connections[user_id]

    async def send_personal_message(self, message: dict, user_id: str) -> bool:
        if user_id in self.active_connections:
            await self.active_connections[user_id].send_json(message)
            return True
        return False

    async def broadcast_event(self, event: dict, exclude_user: str | None = None):
        for user_id, connection in list(self.active_connections.items()):
            if user_id != exclude_user:
                try:
                    await connection.send_json(event)
                except Exception:
                    pass


manager = ConnectionManager()


async def _authenticate(websocket: WebSocket) -> str | None:
    """Espera a 1ª mensagem {"type":"AUTH","token":...} e devolve o user_id do token."""
    try:
        first = await asyncio.wait_for(websocket.receive_json(), timeout=AUTH_TIMEOUT)
    except (asyncio.TimeoutError, WebSocketDisconnect, ValueError, KeyError):
        return None
    if not isinstance(first, dict) or first.get("type") != "AUTH":
        return None
    token = first.get("token")
    return user_from_token(token) if isinstance(token, str) else None


@router.websocket("")   # rota agora é /ws, sem nome na URL
async def websocket_endpoint(websocket: WebSocket):

    await websocket.accept()

    user_id = await _authenticate(websocket)
    if user_id is None:
        log_denied("CONEXÃO WEBSOCKET RECUSADA", [
            "Motivo    : token ausente, inválido ou expirado na mensagem AUTH",
            "Resultado : conexão fechada com código 4401",
        ])
        try:
            await websocket.close(code=4401, reason="Token ausente, inválido ou expirado")
        except RuntimeError:
            pass   # o cliente já havia fechado
        return

    # Bloqueio de conexão duplicada: só DEPOIS de autenticar, para que
    # ninguém consiga "ocupar" o nome de outra pessoa
    if manager.is_user_connected(user_id):
        log_denied("CONEXÃO WEBSOCKET RECUSADA", [
            f"Usuário   : '{user_id}' (autenticado)",
            "Motivo    : já existe uma conexão ativa deste usuário",
            "Resultado : conexão fechada com código 4003",
        ])
        await websocket.close(
            code=4003,
            reason=f"O usuário '{user_id}' já está conectado em outra instância.",
        )
        return

    manager.register(user_id, websocket)

    # O servidor não guarda histórico: cada cliente mantém o seu, cifrado,
    # no próprio dispositivo. Só a fila off-line (Redis) retém mensagens,
    # e apenas até a entrega.

    now = datetime.now().strftime("%H:%M:%S")
    print("\n" + "=" * 60)
    print(f"🟢 [{now}] [CONEXÃO WEBSOCKET] Usuário '{user_id}' conectado.")
    print("=" * 60 + "\n")

    # Notifica os demais usuários da presença
    await manager.broadcast_event(
        {"type": "USER_CONNECTED", "user_id": user_id},
        exclude_user=user_id
    )

    # Entrega mensagens off-line retidas no Redis
    offline_messages = pop_offline_messages(user_id)

    if offline_messages:
        now = datetime.now().strftime("%H:%M:%S")
        print("\n" + "=" * 60)
        print(f"🚀 [{now}] [DESCARGA DE FILA REDIS] Destinatário: '{user_id}'")
        print(
            f" └─ Entregando {len(offline_messages)} mensagem(ns) pendente(s)"
            " cifrada(s) via WS"
        )
        print("=" * 60 + "\n")

        for msg in offline_messages:
            await websocket.send_json(msg)

    try:
        while True:
            data = await websocket.receive_text()
            payload = json.loads(data)

            recipient_id = payload.get("recipient_id")
            encrypted_content = payload.get("encrypted_content", "")

            if (
                not isinstance(recipient_id, str)
                or not recipient_id.strip()
                or not isinstance(encrypted_content, str)
            ):
                continue

            content_length = len(encrypted_content)
            # R5: os membros do grupo viajam SÓ dentro da parte cifrada.
            # group_id aqui é apenas uma dica de roteamento, sem autenticação.
            group_id = payload.get("group_id")
            if not isinstance(group_id, str):
                group_id = None

            # Trunca o texto cifrado para manter o log legível
            preview = (
                encrypted_content[:50] + "..."
                if content_length > 50
                else encrypted_content
            )

            # NOVO: Armazena a mensagem no histórico temporário
            msg_data = {
                "sender_id": user_id,
                "recipient_id": recipient_id,
                "encrypted_content": encrypted_content,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

            # Encaminha a mensagem para o destinatário
            delivered = await manager.send_personal_message(
                msg_data, recipient_id
            )

            now = datetime.now().strftime("%H:%M:%S")

            print("\n" + "=" * 60)

            if delivered:
                print(f"⚡ [{now}] [MENSAGEM ENVIADA - REAL-TIME WS]")
                if group_id:
                    print(f" ├─ Grupo      : {group_id} (dica NÃO autenticada; membros só dentro da cifra)")
                    print(f" ├─ Chave usada: sessão {user_id}->{recipient_id} (cópia individual)")
                print(f" ├─ Remetente  : '{user_id}'")
                print(f" ├─ Destino    : '{recipient_id}'")
                print(
                    f" ├─ Tamanho    : {content_length} bytes "
                    "(Payload Cifrado + HMAC)"
                )
                print(f" ├─ Conteúdo   : {preview}")
                print(" └─ Status     : ✅ Entregue diretamente via WebSocket")

            else:
                push_offline_message(recipient_id, msg_data)

                print(f"📦 [{now}] [MENSAGEM ENFILEIRADA - REDIS]")
                if group_id:
                    print(f" ├─ Grupo      : {group_id} (dica NÃO autenticada; membros só dentro da cifra)")
                print(f" ├─ Remetente  : '{user_id}'")
                print(f" ├─ Destino    : '{recipient_id}' (OFF-LINE)")
                print(
                    f" ├─ Tamanho    : {content_length} bytes "
                    "(Payload Cifrado + HMAC)"
                )
                print(f" ├─ Conteúdo   : {preview}")
                print(
                    f" └─ Status     : 📥 Salva na fila "
                    f"'messages:{recipient_id}' do Redis"
                )

            print("=" * 60 + "\n")

    except WebSocketDisconnect:
        pass

    finally:
        if manager.active_connections.get(user_id) == websocket:
            manager.disconnect(user_id, websocket)

            now = datetime.now().strftime("%H:%M:%S")

            print("\n" + "=" * 60)
            print(
                f"🔴 [{now}] [DESCONEXÃO WEBSOCKET] "
                f"Usuário '{user_id}' desconectado."
            )
            print("=" * 60 + "\n")

            await manager.broadcast_event(
                {"type": "USER_DISCONNECTED", "user_id": user_id},
                exclude_user=user_id,
            )

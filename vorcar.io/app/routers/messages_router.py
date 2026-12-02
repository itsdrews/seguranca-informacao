
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from redis_client import pop_offline_messages, push_offline_message
from routers.auth_router import get_current_user
from schemas import SendMessagePayload
from history_store import save_message

router = APIRouter(prefix="/messages", tags=["messages"])


@router.post("/send", status_code=202)
def send_message(
    payload: SendMessagePayload,
    sender_id: str = Depends(get_current_user),   # remetente = dono do token
):

    msg_data = save_message({
        "sender_id": sender_id,
        "recipient_id": payload.recipient_id,
        "encrypted_content": payload.encrypted_content,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    push_offline_message(payload.recipient_id, msg_data)

    return {
        "status": "queued",
        "recipient_id": payload.recipient_id,
    }


@router.get("/pending")
def get_pending_messages(user_id: str = Depends(get_current_user)):

    messages = pop_offline_messages(user_id)

    return {
        "user_id": user_id,
        "count": len(messages),
        "messages": messages,
    }

# O logout saiu daqui e foi para POST /auth/logout (auth_router.py)
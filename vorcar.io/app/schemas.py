from pydantic import BaseModel, Field


class PublicKeyPayload(BaseModel):
  public_key: str
  sign_public_key: str | None = None


class SendMessagePayload(BaseModel):
  recipient_id: str
  encrypted_content: str  # Mensagem criptografada no cliente (base64/hex)

# --- Desafio-resposta ---
class ChallengeRequest(BaseModel):
  user_id: str = Field(min_length=1, max_length=30)


class ChallengeResponse(BaseModel):
  nonce: str
  expires_in: int


class VerifyRequest(BaseModel):
  user_id: str = Field(min_length=1, max_length=30)
  nonce: str
  signature: str


class TokenResponse(BaseModel):
  access_token: str
  token_type: str = "bearer"
  expires_in: int
const API_URL = "http://127.0.0.1:8000";

// Tipos das respostas da API
type UsersResponse = { users: string[] };
type PublicKeyResponse = { public_key: string; sign_public_key?: string | null };
type ChallengeResponse = { nonce: string; expires_in: number };
type TokenResponse = { access_token: string; token_type: string; expires_in: number };

// Erro HTTP com status, para a tela de login distinguir 401 / 409
export class HttpError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

// Token de sessão: SÓ em memória (nunca em localStorage)
let authToken: string | null = null;

export function setAuthToken(token: string | null): void {
  authToken = token;
}

export function getAuthToken(): string | null {
  return authToken;
}

function authHeaders(): Record<string, string> {
  return authToken ? { Authorization: `Bearer ${authToken}` } : {};
}

// ---------------- Desafio-resposta ----------------

export async function requestChallenge(userId: string): Promise<ChallengeResponse> {
  const response = await fetch(`${API_URL}/auth/challenge`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id: userId }),
  });

  if (!response.ok) {
    throw new HttpError(response.status, `Erro ao pedir desafio: ${response.status}`);
  }

  return response.json();
}

export async function verifyChallenge(
  userId: string,
  nonce: string,
  signature: string
): Promise<string> {
  const response = await fetch(`${API_URL}/auth/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id: userId, nonce, signature }),
  });

  if (!response.ok) {
    throw new HttpError(response.status, `Assinatura recusada: ${response.status}`);
  }

  const data: TokenResponse = await response.json();
  return data.access_token;
}

// ---------------- Chaves ----------------

// Busca todos os usuários cadastrados no backend
export async function getUsers(): Promise<string[]> {
  const response = await fetch(`${API_URL}/keys/`, { headers: authHeaders() });

  if (!response.ok) {
    throw new HttpError(response.status, "Não foi possível consultar os usuários do servidor.");
  }

  const data: UsersResponse = await response.json();
  return data.users;
}

// Registra as DUAS chaves públicas (ECDH + ECDSA) de um usuário
export async function registerPublicKey(
  userId: string,
  publicKeyBase64: string,
  signPublicKeyBase64: string
): Promise<void> {
  const response = await fetch(`${API_URL}/keys/${encodeURIComponent(userId)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify({
      public_key: publicKeyBase64,
      sign_public_key: signPublicKeyBase64,
    }),
  });

  if (response.status === 409) {
    throw new HttpError(409, "Este nome de usuário já está cadastrado.");
  }

  if (!response.ok) {
    throw new HttpError(response.status, `Erro ao registrar chaves: ${response.status}`);
  }
}

// Consulta a chave pública ECDH de um usuário (exige token)
export async function getPublicKey(userId: string): Promise<string | null> {
  const response = await fetch(`${API_URL}/keys/${encodeURIComponent(userId)}`, {
    headers: authHeaders(),
  });

  if (response.status === 404) {
    return null;
  }

  if (!response.ok) {
    throw new HttpError(response.status, `Erro ao consultar chave pública: ${response.status}`);
  }

  const data: PublicKeyResponse = await response.json();
  return data.public_key;
}

// Logout: revoga o token e apaga histórico/pendências no servidor
export async function logoutUser(): Promise<void> {
  const response = await fetch(`${API_URL}/auth/logout`, {
    method: "POST",
    headers: authHeaders(),
  });

  if (!response.ok) {
    throw new HttpError(response.status, `Erro ao encerrar sessão: ${response.status}`);
  }
}

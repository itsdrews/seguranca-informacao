
import { useState, type FormEvent } from "react";
import { HttpError } from "../services/api";
import {
  authenticate,
  getSavedIdentity,
  registerNewIdentity,
} from "../crypto/identity";

type LoginProps = {
  onLogin: (username: string) => void;
};

export default function Login({ onLogin }: LoginProps) {
  const [username, setUsername] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const name = username.trim();

    if (!name || loading) return;

    setLoading(true);
    setError(null);

    try {
      const localIdentity = await getSavedIdentity(name);

      if (localIdentity) {
        // Já existe identidade neste navegador: prova a posse da chave
        await authenticate(name);
      } else {
        // Primeira vez neste navegador: cadastra as duas chaves e autentica
        await registerNewIdentity(name);
      }

      onLogin(name);
    } catch (err) {
      console.error("Erro ao identificar usuário:", err);

      if (err instanceof HttpError && err.status === 409) {
        setError(
          "Este nome já está cadastrado com outra identidade " +
          "(outro navegador ou dispositivo)."
        );
      } else if (err instanceof HttpError && err.status === 401) {
        setError(
          "O servidor recusou a assinatura: a chave deste navegador " +
          "não corresponde a este usuário."
        );
      } else {
        setError(
          "Não foi possível concluir o cadastro ou a identificação. " +
          "Verifique a conexão com o servidor e tente novamente."
        );
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="login-page">
      <div className="login-card">
        <div className="login-icon">🔐</div>

        <h1>Chat Seguro</h1>

        <form onSubmit={handleSubmit}>
          <label htmlFor="username">Nome de usuário</label>

          <input
            id="username"
            type="text"
            placeholder="Ex.: alice"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            maxLength={30}
            disabled={loading}
            required
          />

          {error && (
            <p className="login-error" role="alert">
              {error}
            </p>
          )}

          <button type="submit" disabled={loading}>
            {loading ? "Verificando..." : "Entrar no chat"}
          </button>
        </form>

        <p className="login-footer">🔒</p>
      </div>
    </main>
  );
}

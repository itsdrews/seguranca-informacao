import { useEffect, useState } from "react";
import Login from "./pages/Login";
import Chat from "./pages/Chat";
import { logoutUser, setAuthToken } from "./services/api";
import { authenticate } from "./crypto/identity";
import "./App.css";

function App() {
  const [username, setUsername] = useState<string | null>(null);

  // Após um F5 o token (em memória) se perde, mas a chave continua no
  // IndexedDB: refazemos o desafio-resposta em silêncio.
  const [restoring, setRestoring] = useState(
    () => sessionStorage.getItem("currentUser") !== null
  );

  useEffect(() => {
    const saved = sessionStorage.getItem("currentUser");
    if (!saved) return;

    authenticate(saved)
      .then(() => setUsername(saved))
      .catch(() => sessionStorage.removeItem("currentUser"))
      .finally(() => setRestoring(false));
  }, []);

  function handleLogin(name: string) {
    sessionStorage.setItem("currentUser", name);
    setUsername(name);
  }

  async function handleLogout() {
    try {
      // Revoga o token e apaga histórico/pendências no servidor
      await logoutUser();
    } catch (error) {
      console.warn("Logout no servidor falhou (token já expirado?):", error);
    } finally {
      setAuthToken(null);
      sessionStorage.removeItem("currentUser");
      setUsername(null);
    }
  }

  if (restoring) {
    return (
      <main className="login-page">
        <p>Restaurando sessão...</p>
      </main>
    );
  }

  return (
    <>
      {username === null ? (
        <Login onLogin={handleLogin} />
      ) : (
        <Chat
          currentUser={username}
          onLogout={handleLogout}
        />
      )}
    </>
  );
}

export default App;

import { API_URL } from "./api";

// https:// -> wss:// (WebSocket sobre TLS); http:// -> ws://
const WS_URL = API_URL.replace(/^http/, "ws") + "/ws";

export function connectWebSocket(
  token: string,
  onMessage: (data: Record<string, unknown>) => void,
  onUnauthorized?: () => void,
  onDuplicate?: (reason: string) => void
): WebSocket {
  // O nome do usuário NÃO vai mais na URL: o servidor o descobre pelo token
  const socket = new WebSocket(WS_URL);

  socket.onopen = () => {
    // 1ª mensagem obrigatória (o navegador não deixa mandar header Authorization no WS)
    socket.send(JSON.stringify({ type: "AUTH", token }));
    console.log("WebSocket conectado; token enviado.");
  };

  socket.onmessage = (event: MessageEvent) => {
    try {
      const data = JSON.parse(event.data);
      onMessage(data);
    } catch (error) {
      console.error("Erro ao interpretar evento:", error);
    }
  };

  socket.onerror = () => {
    console.error("Erro na conexão WebSocket.");
  };

  socket.onclose = (event) => {
    console.log("WebSocket desconectado:", event.code, event.reason);

    if (event.code === 4401) {
      onUnauthorized?.();
    }

    // 4003: o mesmo usuário já tem uma conexão ativa (outra aba, janela ou o CLI)
    if (event.code === 4003) {
      onDuplicate?.(event.reason);
    }
  };

  return socket;
}

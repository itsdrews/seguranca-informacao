
const WS_URL = "ws://127.0.0.1:8000/ws";

export function connectWebSocket(
  token: string,
  onMessage: (data: Record<string, unknown>) => void,
  onUnauthorized?: () => void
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
  };

  return socket;
}

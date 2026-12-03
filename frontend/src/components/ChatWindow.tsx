import { useEffect, useRef, useState, type FormEvent } from "react";
import MessageBubble, { type Message } from "./MessageBubble";
import type { ContactState } from "../crypto/contacts";

export type Conversation =
  | { kind: "direct"; id: string; peer: string }
  | { kind: "group"; id: string; members: string[] };

type ChatWindowProps = {
  currentUser: string;
  conversation: Conversation | null;
  messages: Message[];
  contactStateOf: (peer: string) => ContactState;
  blockedPeers: string[];
  onSendMessage: (text: string) => void;
  getSafetyNumber: (peer: string) => Promise<string>;
  onConfirmContact: (peer: string) => void;
  onTrustContact: (peer: string) => Promise<void>;
};

export default function ChatWindow({
  currentUser,
  conversation,
  messages,
  contactStateOf,
  blockedPeers,
  onSendMessage,
  getSafetyNumber,
  onConfirmContact,
  onTrustContact,
}: ChatWindowProps) {
  const [inputMessage, setInputMessage] = useState("");
  // Painel do número de segurança; vale só para a conversa em que foi aberto
  const [safety, setSafety] = useState<{ conversationId: string; peer: string; number: string } | null>(null);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  // Rola automaticamente até a mensagem mais recente
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, conversation?.id]);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const text = inputMessage.trim();
    if (!text || !conversation || blockedPeers.length) return;
    onSendMessage(text);
    setInputMessage("");
  }

  async function showSafetyNumber(conversationId: string, peer: string) {
    try {
      setSafety({ conversationId, peer, number: await getSafetyNumber(peer) });
    } catch (err) {
      setSafety({ conversationId, peer, number: err instanceof Error ? err.message : "Indisponível." });
    }
  }

  if (!conversation) {
    return (
      <main className="chat-window chat-empty">
        <div className="empty-chat-content">
          <div className="empty-chat-icon">🔐</div>
          <h2>Chat Seguro</h2>
          <p>Selecione um contato ou crie um grupo para iniciar uma conversa.</p>
          <span>Suas conversas aparecerão aqui.</span>
        </div>
      </main>
    );
  }

  const isGroup = conversation.kind === "group";
  const peers = isGroup ? conversation.members.filter((m) => m !== currentUser) : [conversation.peer];
  const title = isGroup ? peers.join(", ") : conversation.peer;
  const directState = isGroup ? null : contactStateOf(conversation.peer);

  return (
    <main className="chat-window">
      {/* Cabeçalho da conversa */}
      <header className="chat-header">
        <div className="chat-contact">
          <div className="chat-avatar">{isGroup ? "👥" : title.charAt(0).toUpperCase()}</div>
          <div className="chat-contact-info">
            <strong>{title}</strong>
            <span>
              {isGroup
                ? `Grupo ${conversation.id} · membros autenticados dentro da cifra`
                : directState === "verificado"
                  ? "✅ Chave verificada"
                  : directState === "alterado"
                    ? "⚠️ A chave deste contato mudou"
                    : "Chave fixada, não verificada"}
            </span>
          </div>
        </div>

        <div className="chat-security">
          {peers.map((peer) => (
            <button key={peer} className="verify-button" onClick={() => showSafetyNumber(conversation.id, peer)}>
              Verificar{isGroup ? ` ${peer}` : ""}
            </button>
          ))}
        </div>
      </header>

      {/* R3: contato com chave alterada fica bloqueado */}
      {blockedPeers.map((peer) => (
        <div key={peer} className="key-alert">
          <span>
            ⚠️ A chave de <strong>{peer}</strong> mudou desde a última conversa. Envio e
            recebimento estão bloqueados. Confirme com {peer} por outro canal antes de confiar.
          </span>
          <button onClick={() => onTrustContact(peer)}>Confiar na nova chave</button>
        </div>
      ))}

      {/* R3: número de segurança */}
      {safety && safety.conversationId === conversation.id && (
        <div className="safety-panel">
          <div>
            <strong>Número de segurança com {safety.peer}</strong>
            <code>{safety.number}</code>
            <span>
              Compare com o número que {safety.peer} vê. Se for igual nos dois lados, ninguém
              trocou as chaves no caminho.
            </span>
          </div>
          <div className="safety-actions">
            {contactStateOf(safety.peer) === "nao-verificado" && (
              <button
                onClick={() => {
                  onConfirmContact(safety.peer);
                  setSafety(null);
                }}
              >
                Marcar como verificado
              </button>
            )}
            <button className="secondary" onClick={() => setSafety(null)}>
              Fechar
            </button>
          </div>
        </div>
      )}

      {/* Área das mensagens */}
      <div className="chat-messages">
        {messages.length === 0 ? (
          <div className="chat-no-messages">
            <div className="no-messages-icon">💬</div>
            <h3>Nenhuma mensagem ainda</h3>
            <p>
              Envie uma mensagem para iniciar a conversa com <strong>{title}</strong>.
            </p>
          </div>
        ) : (
          <div className="messages-list">
            {messages.map((message) => (
              <MessageBubble
                key={message.id}
                message={message}
                currentUser={currentUser}
                showSender={isGroup}
              />
            ))}
            <div ref={messagesEndRef} />
          </div>
        )}
      </div>

      {/* Campo de envio */}
      <form className="chat-input-area" onSubmit={handleSubmit}>
        <input
          type="text"
          placeholder={blockedPeers.length ? "Envio bloqueado: chave alterada" : "Digite sua mensagem..."}
          value={inputMessage}
          onChange={(event) => setInputMessage(event.target.value)}
          maxLength={2000}
          disabled={blockedPeers.length > 0}
        />
        <button
          type="submit"
          className="send-button"
          disabled={!inputMessage.trim() || blockedPeers.length > 0}
          title="Enviar mensagem"
        >
          ➤
        </button>
      </form>
    </main>
  );
}

import { useCallback, useEffect, useRef, useState } from "react";
import Sidebar from "../components/Sidebar";
import ChatWindow, { type Conversation } from "../components/ChatWindow";
import type { Message } from "../components/MessageBubble";
import { getAuthToken, getUsers } from "../services/api";
import { connectWebSocket } from "../services/websocket";
import {
  decryptMessage,
  encryptMessage,
  forgetSessions,
  refreshSession,
  type GroupInfo,
} from "../crypto/messageCrypto";
import {
  KeyChangedError,
  confirmContact,
  contactSafetyNumber,
  contactState,
  fetchBundle,
  loadContacts,
  onContactsChange,
  trustContact,
} from "../crypto/contacts";
import { groupId, sortedUnique } from "../crypto/protocol";

type ChatProps = {
  currentUser: string;
  onLogout: () => void;
};

type IncomingMessage = {
  sender_id?: string;
  encrypted_content?: string;
  type?: string;
  user_id?: string;
};

function describeError(err: unknown, fallback: string): string {
  if (err instanceof KeyChangedError) return err.message;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function Chat({ currentUser, onLogout }: ChatProps) {
  const [contacts, setContacts] = useState<string[]>([]);
  const [groups, setGroups] = useState<Record<string, string[]>>({});
  const [selected, setSelected] = useState<string | null>(null);
  const [messages, setMessages] = useState<Record<string, Message[]>>({});
  const [error, setError] = useState<string | null>(null);
  // Muda sempre que o estado de algum contato muda (fixado, verificado, alterado)
  const [, setContactsVersion] = useState(0);

  const socketRef = useRef<WebSocket | null>(null);

  const onLogoutRef = useRef(onLogout);
  useEffect(() => {
    onLogoutRef.current = onLogout;
  }, [onLogout]);

  useEffect(() => onContactsChange(() => setContactsVersion((v) => v + 1)), []);

  const addMessage = useCallback((conversationId: string, message: Message) => {
    setMessages((previous) => ({
      ...previous,
      [conversationId]: [...(previous[conversationId] || []), message],
    }));
  }, []);

  // Consulta usuários cadastrados no FastAPI
  useEffect(() => {
    let active = true;

    async function loadContactsList() {
      try {
        const users = await getUsers();
        if (!active) return;
        setContacts(users.filter((u) => u.toLowerCase() !== currentUser.toLowerCase()));
      } catch (err) {
        console.error("Erro ao buscar contatos:", err);
        if (active) setError("Não foi possível carregar os contatos.");
      }
    }

    loadContactsList();
    const interval = window.setInterval(loadContactsList, 5000);

    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [currentUser]);

  // Conecta o usuário ao WebSocket
  useEffect(() => {
    let active = true;

    const socket = connectWebSocket(
      getAuthToken() ?? "",
      async (data: IncomingMessage) => {
        if (!active) return;

        if (data.type === "KEY_DEPOSITED" || data.type === "KEY_ROTATED") {
          try {
            const users = await getUsers();
            if (active) setContacts(users.filter((u) => u.toLowerCase() !== currentUser.toLowerCase()));
          } catch (err) {
            console.error("Erro ao atualizar contatos:", err);
          }

          // R2/R3: um contato trocou as chaves -> confere com as fixadas
          const peer = data.user_id;
          if (data.type === "KEY_ROTATED" && peer && peer !== currentUser && loadContacts(currentUser)[peer]) {
            forgetSessions(currentUser, peer);
            fetchBundle(currentUser, peer).catch((err) => {
              if (active && err instanceof KeyChangedError) setError(err.message);
            });
          }
          return;
        }

        if (data.type === "USER_CONNECTED" || data.type === "USER_DISCONNECTED") {
          console.log(data.type === "USER_CONNECTED" ? "Usuário conectado:" : "Usuário desconectado:", data.user_id);
          return;
        }

        // Recebe mensagem criptografada
        if (data.sender_id && data.encrypted_content) {
          const sender = data.sender_id;
          try {
            const decrypted = await decryptMessage(currentUser, sender, data.encrypted_content);
            if (!active) return;

            let conversationId = sender;
            if (decrypted.group) {
              const group = decrypted.group;
              conversationId = group.id;
              setGroups((previous) =>
                previous[group.id] ? previous : { ...previous, [group.id]: sortedUnique(group.members) }
              );
            }

            addMessage(conversationId, {
              id: crypto.randomUUID(),
              sender,
              text: decrypted.text,
              timestamp: decrypted.timestamp,
            });
          } catch (err) {
            console.error("Mensagem descartada:", err);
            if (active) setError(`Mensagem de ${sender} descartada: ${describeError(err, "falha ao decifrar")}`);
          }
        }
      },
      () => onLogoutRef.current() // 4401: token inválido -> volta ao login
    );

    socketRef.current = socket;

    return () => {
      active = false;
      if (socketRef.current === socket) socketRef.current = null;
      socket.close();
    };
  }, [currentUser, addMessage]);

  // Conversa aberta: privada (contato) ou em grupo
  const conversation: Conversation | null = selected
    ? groups[selected]
      ? { kind: "group", id: selected, members: groups[selected] }
      : { kind: "direct", id: selected, peer: selected }
    : null;

  const peersOf = (conv: Conversation): string[] =>
    conv.kind === "group" ? conv.members.filter((m) => m !== currentUser) : [conv.peer];

  const blockedPeers = conversation
    ? peersOf(conversation).filter((p) => contactState(currentUser, p) === "alterado")
    : [];

  async function handleSelect(id: string) {
    setSelected(id);
    setError(null);
    const peers = groups[id] ? groups[id].filter((m) => m !== currentUser) : [id];
    for (const peer of peers) {
      // Atualiza a sessão (pré-chave mais recente) e fixa a chave no 1º contato
      refreshSession(currentUser, peer).catch((err) => setError(describeError(err, `Falha com ${peer}.`)));
    }
  }

  async function handleCreateGroup(members: string[]) {
    const all = sortedUnique([...members, currentUser]);
    const id = await groupId(all);
    setGroups((previous) => ({ ...previous, [id]: all }));
    handleSelect(id);
  }

  // Criptografa e envia (uma cópia por membro, no caso de grupo)
  async function handleSendMessage(text: string) {
    if (!conversation) return;

    const socket = socketRef.current;
    if (!socket || socket.readyState !== WebSocket.OPEN) {
      setError("WebSocket desconectado. Não foi possível enviar.");
      return;
    }
    if (blockedPeers.length) {
      setError(`Envio bloqueado: a chave de ${blockedPeers.join(", ")} mudou.`);
      return;
    }

    const group: GroupInfo | null =
      conversation.kind === "group" ? { id: conversation.id, members: conversation.members } : null;
    const msgId = crypto.randomUUID().replace(/-/g, ""); // o mesmo em todas as cópias

    try {
      for (const recipient of peersOf(conversation)) {
        const encryptedContent = await encryptMessage(currentUser, recipient, text, group, msgId);
        if (socket.readyState !== WebSocket.OPEN) {
          throw new Error("Conexão encerrada durante a criptografia.");
        }
        socket.send(JSON.stringify({
          recipient_id: recipient,
          encrypted_content: encryptedContent,
          ...(group ? { group_id: group.id } : {}), // só dica de roteamento para o log
        }));
      }

      addMessage(conversation.id, {
        id: crypto.randomUUID(),
        sender: currentUser,
        text,
        timestamp: new Date().toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" }),
      });
      setError(null);
    } catch (err) {
      console.error("Erro ao enviar mensagem:", err);
      setError(describeError(err, "Não foi possível criptografar ou enviar a mensagem."));
    }
  }

  return (
    <div className="chat-layout">
      <Sidebar
        currentUser={currentUser}
        contacts={contacts}
        groups={groups}
        selected={selected}
        contactStateOf={(peer) => contactState(currentUser, peer)}
        onSelect={handleSelect}
        onCreateGroup={handleCreateGroup}
        onLogout={onLogout}
      />

      <ChatWindow
        currentUser={currentUser}
        conversation={conversation}
        messages={selected ? messages[selected] || [] : []}
        contactStateOf={(peer) => contactState(currentUser, peer)}
        blockedPeers={blockedPeers}
        onSendMessage={handleSendMessage}
        getSafetyNumber={(peer) => contactSafetyNumber(currentUser, peer)}
        onConfirmContact={(peer) => confirmContact(currentUser, peer)}
        onTrustContact={async (peer) => {
          try {
            forgetSessions(currentUser, peer);
            await trustContact(currentUser, peer);
            setError(null);
          } catch (err) {
            setError(describeError(err, `Não foi possível confiar em ${peer}.`));
          }
        }}
      />

      {error && (
        <div
          role="alert"
          className="chat-error"
          onClick={() => setError(null)}
          title="Clique para fechar"
        >
          {error}
        </div>
      )}
    </div>
  );
}

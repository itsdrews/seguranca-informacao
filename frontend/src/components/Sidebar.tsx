import { useState } from "react";
import type { ContactState } from "../crypto/contacts";

type SidebarProps = {
  currentUser: string;
  contacts: string[];
  groups: Record<string, string[]>;
  selected: string | null;
  contactStateOf: (contact: string) => ContactState;
  onSelect: (id: string) => void;
  onCreateGroup: (members: string[]) => void;
  onLogout: () => void;
};

const STATE_LABEL: Record<ContactState, string> = {
  novo: "Iniciar conversa",
  "nao-verificado": "Chave fixada, não verificada",
  verificado: "✅ Chave verificada",
  alterado: "⚠️ A chave mudou",
};

export default function Sidebar({
  currentUser,
  contacts,
  groups,
  selected,
  contactStateOf,
  onSelect,
  onCreateGroup,
  onLogout,
}: SidebarProps) {
  const [search, setSearch] = useState("");
  const [creatingGroup, setCreatingGroup] = useState(false);
  const [picked, setPicked] = useState<string[]>([]);

  const filteredContacts = contacts.filter((contact) =>
    contact.toLowerCase().includes(search.toLowerCase())
  );

  function togglePick(contact: string) {
    setPicked((previous) =>
      previous.includes(contact) ? previous.filter((c) => c !== contact) : [...previous, contact]
    );
  }

  function finishGroup() {
    onCreateGroup(picked);
    setPicked([]);
    setCreatingGroup(false);
  }

  return (
    <aside className="sidebar">
      <div className="sidebar-header">
        <div className="sidebar-user">
          <div className="user-avatar">{currentUser.charAt(0).toUpperCase()}</div>
          <div className="user-info">
            <strong>{currentUser}</strong>
            <span>Meu perfil</span>
          </div>
        </div>

        <button className="logout-button" onClick={onLogout} title="Sair do chat">
          Sair
        </button>
      </div>

      <div className="sidebar-title">
        <h2>Conversas</h2>
        <button
          className="group-button"
          onClick={() => {
            setCreatingGroup((v) => !v);
            setPicked([]);
          }}
        >
          {creatingGroup ? "Cancelar" : "+ Grupo"}
        </button>
      </div>

      <div className="sidebar-search">
        <input
          type="text"
          placeholder="Buscar contato..."
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
      </div>

      {creatingGroup && (
        <div className="group-picker">
          <span>Selecione 2 ou mais contatos</span>
          <button className="group-button" disabled={picked.length < 2} onClick={finishGroup}>
            Criar grupo ({picked.length})
          </button>
        </div>
      )}

      <div className="contact-list">
        {Object.entries(groups).map(([id, members]) => (
          <button
            key={id}
            className={`contact-item ${selected === id ? "contact-item--active" : ""}`}
            onClick={() => onSelect(id)}
          >
            <div className="contact-avatar">👥</div>
            <div className="contact-info">
              <strong>{members.filter((m) => m !== currentUser).join(", ")}</strong>
              <span>Grupo {id}</span>
            </div>
          </button>
        ))}

        {filteredContacts.length === 0 ? (
          <p className="empty-contacts">Nenhum contato encontrado.</p>
        ) : (
          filteredContacts.map((contact) => {
            const state = contactStateOf(contact);
            return (
              <button
                key={contact}
                className={`contact-item ${
                  !creatingGroup && selected === contact ? "contact-item--active" : ""
                } ${state === "alterado" ? "contact-item--warning" : ""}`}
                onClick={() => (creatingGroup ? togglePick(contact) : onSelect(contact))}
              >
                {creatingGroup && (
                  <input type="checkbox" readOnly checked={picked.includes(contact)} tabIndex={-1} />
                )}
                <div className="contact-avatar">{contact.charAt(0).toUpperCase()}</div>
                <div className="contact-info">
                  <strong>{contact}</strong>
                  <span>{STATE_LABEL[state]}</span>
                </div>
              </button>
            );
          })
        )}
      </div>

      <div className="sidebar-footer">
        <span>🔐 Chat Seguro</span>
      </div>
    </aside>
  );
}

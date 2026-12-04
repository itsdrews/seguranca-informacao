# Segurança e Criptografia de Comunicação em Chat
## Algoritmo Blowfish + ECDH + HMAC

Sistema de chat com criptografia ponta-a-ponta (E2E). Cada usuário tem uma chave
de identidade **ECDH P-256**, uma chave de assinatura **ECDSA P-256** e uma
pré-chave assinada; o acordo de chaves (X3DH simplificado, com uma chave efêmera
por sessão) gera um segredo do qual o **HKDF-SHA256** deriva uma chave para o
**Blowfish-CBC** (cifra) e outra para o **HMAC-SHA256** (integridade). O login
é por **desafio-resposta** com a chave ECDSA. As mensagens trafegam cifradas via
WebSocket sobre **TLS** (HTTPS/WSS com certificados do mkcert), com fila
**Redis** para destinatários offline e **SQLite** para as chaves públicas.

O projeto tem dois clientes que falam com o mesmo backend:

- **CLI** (`vorcar.io/app/cli_chat.py`) — cliente de terminal em Python.
- **Frontend** (`frontend/`) — aplicação web em React + Vite.

---

## Pré-requisitos

| Ferramenta | Para quê | Verificar |
|-----------|----------|-----------|
| [uv](https://docs.astral.sh/uv/) | Ambiente/dependências Python | `uv --version` |
| [Docker](https://docs.docker.com/) | Rodar o Redis | `docker --version` |
| [Node.js](https://nodejs.org/) 18+ | Rodar o frontend | `node --version` |
| [mkcert](https://github.com/FiloSottile/mkcert) | Certificados TLS locais (HTTPS/WSS) | `mkcert -version` |

Instalar o mkcert no Windows (uma das opções, depois **abra um terminal novo**):

```powershell
winget install FiloSottile.mkcert
# ou: choco install mkcert
```

No macOS: `brew install mkcert`. No Linux: pacote `mkcert` da distribuição
(e `libnss3-tools` para o Firefox/Chrome confiarem no certificado).

---

## Início rápido (Windows): um script sobe tudo

> **Importante (primeira execução):**
> 1. Abra o terminal (PowerShell ou Prompt de Comando) **como administrador**:
>    botão direito no ícone > "Executar como administrador". A instalação da
>    autoridade do mkcert (`mkcert -install`) precisa dessa permissão.
> 2. Rode o script **a partir da pasta do projeto** (a raiz do repositório). O
>    certificado precisa ficar na pasta `certs\` **dentro do projeto**: é lá que
>    o servidor, o frontend e o CLI procuram por ele.
>
> Depois que os certificados existirem, o script pode rodar sem administrador.

Na raiz do repositório:

```powershell
cd "caminho\para\o\projeto"          # a pasta onde está o iniciar.bat
.\iniciar.bat                       # Redis + servidor + frontend, e abre o navegador
.\iniciar.bat -Clientes alice,bob   # idem, e abre um cliente CLI para cada usuário
```

O `iniciar.bat` é só um atalho para o `iniciar.ps1` (dá para abrir com dois
cliques). Rodando o `.ps1` direto, use
`powershell -ExecutionPolicy Bypass -File .\iniciar.ps1 -Clientes alice,bob`.

O script:

1. confere se `docker`, `uv`, `node`, `npm` e `mkcert` estão instalados;
2. **na primeira vez**, roda `mkcert -install` (o Windows pede para confirmar a
   instalação da autoridade local) e gera o certificado em `certs\`;
3. copia a autoridade do mkcert para `certs\rootCA.pem`, que o CLI usa para
   confiar no servidor;
4. sobe o Redis no Docker (`docker start redis` ou `docker run`, se não existir)
   e espera ele responder;
5. roda `uv sync` e, se faltar, `npm install`;
6. abre o servidor em `https://localhost:8000` e o frontend em
   `https://localhost:5173`, cada um na sua janela, e espera o servidor responder;
7. abre os clientes CLI pedidos e o navegador.

Opções: `-SemFrontend` (só Redis, servidor e CLIs) e `-SemNavegador`.
Para encerrar, feche as janelas e rode `docker stop redis`.

---

## HTTPS/WSS com mkcert

Todo o tráfego entre clientes e servidor usa **TLS** (`https://` e `wss://`).
A criptografia ponta a ponta protege o **conteúdo** das mensagens mesmo sem TLS,
mas sem ele o token de sessão (`Authorization: Bearer ...`), as rotas, os nomes
de usuário e os metadados (quem fala com quem, quando) trafegam em claro. Com
TLS, o cliente também **autentica o servidor**: só conecta se o certificado foi
emitido pela autoridade esperada, então um servidor impostor é recusado.

O [mkcert](https://github.com/FiloSottile/mkcert) cria uma autoridade
certificadora local, instala-a como confiável no sistema e no navegador, e emite
certificados para `localhost` sem aviso de "conexão não é particular".

Gerar os certificados manualmente (o `iniciar.ps1` já faz isso). Abra o
terminal **como administrador** e entre **na pasta do projeto** antes de rodar
os comandos: o certificado precisa ser gerado em `certs/` dentro do projeto.

```powershell
mkcert -install
mkdir certs
mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem localhost 127.0.0.1 ::1

# o CLI (Python) não usa o repositório de certificados do Windows: copie a CA
Copy-Item "$(mkcert -CAROOT)\rootCA.pem" certs\rootCA.pem     # PowerShell
# cp "$(mkcert -CAROOT)/rootCA.pem" certs/rootCA.pem           # macOS/Linux
```

| Arquivo em `certs/` | Uso |
|---|---|
| `localhost.pem` / `localhost-key.pem` | certificado e chave do servidor e do Vite (válidos para `localhost`, `127.0.0.1` e `::1`) |
| `rootCA.pem` | autoridade do mkcert, usada pelo CLI para verificar o servidor |

A pasta `certs/` não é versionada: cada pessoa gera a sua. **Nunca compartilhe**
o `rootCA-key.pem` que fica na pasta do mkcert (`mkcert -CAROOT`): quem tiver
essa chave consegue emitir certificados aceitos pela sua máquina.

Rodar sem TLS (por exemplo, para comparar numa captura do Wireshark):

- servidor: `uv run uvicorn main:app --reload` (sem as opções `--ssl-*`);
- CLI: defina `VORCAR_SERVIDOR=http://localhost:8000`. O cliente avisa
  `[SEM TLS]` ao iniciar;
- frontend: crie `frontend/.env.local` com `VITE_API_URL=http://127.0.0.1:8000`
  e apague ou renomeie a pasta `certs/` (sem certificado, o Vite sobe em http).

---

## Autenticidade das chaves: autoridade do servidor

Ninguém precisa verificar chaves à mão. O servidor tem uma **autoridade** (um
par de chaves ECDSA P-256 em `vorcar.io/app/server_authority.pem`, criado na
primeira execução e não versionado) que **assina um certificado** sobre
(usuário, chave ECDH, chave ECDSA) a cada cadastro e a cada troca de chaves.

Cadeia de confiança:

```
CA do mkcert -> certificado TLS do servidor -> chave da autoridade (GET /authority)
             -> certificado das chaves de cada usuário
```

- O cliente obtém a chave da autoridade por **HTTPS**, com o certificado TLS
  verificado; por isso pode confiar nela.
- As chaves de um contato só são usadas se vierem com certificado válido. Uma
  **troca de chaves certificada é aceita automaticamente** (com o contato online,
  pelo evento `KEY_ROTATED`; offline, ao receber a próxima mensagem).
- Chaves **sem** certificado válido são recusadas e a conversa fica bloqueada:
  isso detecta chaves trocadas direto no banco, certificados forjados por outra
  autoridade e certificados copiados de outro usuário.
- Cada cliente confere também o próprio certificado ao entrar (`[MEU CERTIFICADO]`).

**Contrapartida (para o relatório):** o servidor passa a ser **confiável** para
dizer quais são as chaves de cada usuário, como uma autoridade certificadora.
Quem alterar o banco sem a chave da autoridade é detectado; um servidor
comprometido, que tenha a chave da autoridade, consegue certificar chaves falsas.
Por isso o `server_authority.pem` deve ser protegido como qualquer chave privada.

Se o `server_authority.pem` for perdido ou trocado, os certificados antigos
deixam de valer e o servidor avisa na inicialização (`[AUTORIDADE] ... NÃO
conferem`). Ele **não** re-certifica sozinho, para não legitimar um banco
adulterado. Se a troca foi intencional, reinicie uma vez com a variável
`VORCAR_RECERTIFICAR=1`.

---

## Tutorial de execução (passo a passo manual)

Os passos abaixo fazem o mesmo que o `iniciar.ps1`, um de cada vez. Antes,
gere os certificados (seção anterior).

### Passo 1 — Instalar o uv (se ainda não tiver)

```bash
pip install uv
```

### Passo 2 — Subir o Redis via Docker

A fila de mensagens offline usa o Redis na porta padrão `6379`:

```bash
docker run -d --name redis -p 6379:6379 redis
```

Se o container já existir de uma execução anterior, basta reiniciá-lo:

```bash
docker start redis
```

> O servidor **não sobe** sem o Redis: há uma verificação de conexão no startup
> (`vorcar.io/app/main.py`) que aborta com erro se a porta 6379 não responder.

### Passo 3 — Instalar as dependências do backend

```bash
cd vorcar.io
uv sync
```

### Passo 4 — Subir o servidor (API + WebSocket) com HTTPS

A partir de `vorcar.io/app`:

```bash
cd app
uv run uvicorn main:app --reload --ssl-certfile ../../certs/localhost.pem --ssl-keyfile ../../certs/localhost-key.pem
```

O servidor sobe em `https://localhost:8000`. Confira em `https://localhost:8000/`
(deve responder `"transporte": "TLS (https/wss)"`) ou abra a documentação
interativa em `https://localhost:8000/docs`.

### Passo 5a — Usar o cliente CLI

Em **outro terminal**, a partir de `vorcar.io/app`, suba um cliente por usuário:

```bash
uv run cli_chat.py alice
```

```bash
uv run cli_chat.py bob
```

O CLI conecta em `https://localhost:8000` / `wss://localhost:8000/ws` e só
aceita o certificado emitido pela autoridade em `certs/rootCA.pem`. Variáveis
opcionais: `VORCAR_SERVIDOR` (outro endereço), `VORCAR_CA` (outra autoridade) e
`VORCAR_SENHA` (senha das chaves locais).

Ao iniciar, o cliente pede a senha das chaves locais (Enter = sem senha),
cadastra as chaves públicas, autentica por desafio-resposta, publica uma
pré-chave assinada e mostra os comandos:

```
/keys                  - Lista usuários e o estado das chaves
/chat <u1> [u2 ...]    - Conversa privada ou em grupo
/rotacionar            - Troca as próprias chaves
/prekey                - Publica uma nova pré-chave
/historico [conversa]  - Mostra o histórico local (as últimas 10 aparecem ao abrir o /chat)
/status                - Destinatários, pré-chaves e contatos certificados
/ajuda                 - Exibe a ajuda
/sair                  - Encerra o chat
```

Fluxo típico: no terminal da Alice, `/chat bob` e comece a digitar; para um
grupo, `/chat bob carol`. Arquivos locais de cada usuário (não versionados):

| Arquivo | Conteúdo |
|---|---|
| `alice_private.pem` / `alice_sign.pem` | chaves de identidade (ECDH) e de assinatura (ECDSA) |
| `alice_prekeys.json` | as 3 pré-chaves mais recentes |
| `alice_contatos.json` | últimas chaves certificadas vistas de cada contato |
| `alice_counters.json` | contadores anti-replay |
| `alice_evidencias.jsonl` | mensagens recebidas com a assinatura do remetente |
| `alice_historico.jsonl` | histórico das conversas (enviadas e recebidas) |

**Histórico:** com criptografia ponta a ponta e sigilo futuro, o servidor não
consegue devolver mensagens legíveis (as chaves de sessão deixam de existir).
Por isso cada cliente guarda o próprio histórico: o CLI no arquivo acima e o
navegador no IndexedDB, cifrado com AES-GCM por uma chave não exportável. O
servidor **não guarda histórico**: só retém mensagens cifradas na fila off-line
do Redis até a entrega. Assim ele não acumula o registro de quem falou com quem.

Para provar a autoria de uma mensagem recebida (não-repúdio), qualquer pessoa
pode rodar `uv run verificar_evidencia.py bob_evidencias.jsonl`.

### Passo 5b — Usar o frontend web

Em **outro terminal**, a partir de `frontend/`:

```bash
cd frontend
npm install
npm run dev
```

Abra `https://localhost:5173`. O Vite usa o mesmo certificado de `certs/` (se
não encontrar, avisa e sobe em http). O frontend consome a API em
`https://127.0.0.1:8000` e `wss://127.0.0.1:8000/ws` (CORS liberado para
`https://localhost:5173` em `main.py`) e implementa o mesmo protocolo do CLI
via Web Crypto API, de modo que clientes web e CLI conversam entre si.

### Resumo (ordem de inicialização)

```
0. certificados com o mkcert (uma vez)  -> ou simplesmente: .\iniciar.bat
1. docker start redis                    (ou o docker run do passo 2)
2. cd vorcar.io/app && uv run uvicorn main:app --reload --ssl-certfile ../../certs/localhost.pem --ssl-keyfile ../../certs/localhost-key.pem
3a. uv run cli_chat.py alice             (e bob em outro terminal)
3b. cd frontend && npm run dev
```

### Problemas comuns

| Sintoma | Causa e solução |
|---|---|
| `'mkcert' não encontrado` logo após instalar | O PATH só é atualizado em terminais novos: feche e abra o terminal |
| CLI: `autoridade certificadora não encontrada` | Falta `certs/rootCA.pem`: rode o `iniciar.ps1` ou o `Copy-Item` da seção HTTPS |
| CLI: `certificado ... não é confiável` | O `rootCA.pem` não é o da sua máquina (copiado de um colega?) ou o certificado foi gerado por outra CA: gere de novo |
| Navegador: "conexão não é particular" | Falta o `mkcert -install` nesta máquina, ou o navegador estava aberto durante a instalação: reinicie-o. No Firefox, instale o `certutil` (NSS) |
| Frontend não conecta, sem erro claro | Abra `https://127.0.0.1:8000/` no mesmo navegador: se aparecer aviso de certificado, a CA não está instalada |
| `'node' não encontrado` usando o **fnm** | O script ativa o fnm sozinho (`fnm env`), mas precisa de uma versão padrão: `fnm list` e depois `fnm default <versão>` |
| `mkcert -install` falha ou o navegador continua sem confiar no certificado | Rode o terminal **como administrador** e repita `mkcert -install` |
| Servidor/Vite/CLI não encontram o certificado | Ele foi gerado fora do projeto: os arquivos precisam estar em `certs/` na **raiz do projeto** (rode o mkcert a partir dela) |
| Servidor "congela": o log para de andar e o navegador mostra `ERR_TIMED_OUT` (ex.: no login) | Alguém clicou ou selecionou texto na janela do servidor, que entrou no modo **"Selecionar"** (aparece no título) e pausou o programa. Clique na janela e aperte **Esc**. As janelas abertas pelo `iniciar.ps1` já vêm com a "Edição Rápida" desligada; em terminais abertos à mão, desligue em Propriedades > Opções > "Modo de Edição Rápida" |
| `Invoke-WebRequest`: "A conexão subjacente estava fechada: Erro inesperado em um envio" | Limitação do cliente HTTPS do Windows PowerShell 5.1 (.NET Framework), não do servidor. O `iniciar.ps1` já não usa o `Invoke-WebRequest`; para testar à mão, use o navegador ou `curl.exe https://127.0.0.1:8000/` |
| `running scripts is disabled on this system` | Use o `iniciar.bat` ou `powershell -ExecutionPolicy Bypass -File .\iniciar.ps1` |

---

## Demonstrações e testes de segurança (relatório)

Scripts em `vorcar.io/app/attacks/` que usam o **cliente e o servidor reais**
para provar cada pilar. Cada linha de resultado mostra 🛡️ BLOQUEADO (ataque
barrado), ✅ ACEITO (caso legítimo) ou ⚠️ (o esperado não aconteceu) e, entre
parênteses, o log `⛔` que o cliente vítima registrou.

| Script | Pilar | O que mostra |
|---|---|---|
| `confidencialidade_demo.py` | Confidencialidade | Segredo igual nos dois lados sem trafegar; o que um curioso com acesso total ao servidor vê (fila do Redis só com cifra, `app.db` só com chaves públicas, nenhuma chave privada); segredo novo a cada sessão; um segredo por par no grupo; sigilo futuro; versão do TLS e suíte negociadas |
| `integridade_demo.py` | Integridade | Sem HMAC, o CBC é maleável ("R$100,00" vira "R$900,00"); com HMAC, bit-flip, troca de cifra, contador alterado, replay, reflexão e grupo inconsistente são descartados; extra: o HMAC não prova autoria, a assinatura ECDSA prova |
| `mitm_bloqueado.py` | Autenticação | Ataque Man-in-the-Middle de Sauron: pela API, pelo banco adulterado, por servidor impostor; e o limite do modelo (chave da autoridade roubada) |
| `mitm_demo.py` | Autenticação (antes) | O mesmo ataque funcionando na versão vulnerável (commit `fa0a2a5`) |

```powershell
cd vorcar.io\app        # com o servidor e o Redis no ar (iniciar.bat)
uv run python attacks\confidencialidade_demo.py
uv run python attacks\integridade_demo.py
uv run python attacks\mitm_bloqueado.py
```

- Os personagens (frodo, sam e pippin; gandalf, elrond e sauron no MITM) são
  criados na primeira execução. As chaves ficam em `attacks/_demo_pilares/` e
  `attacks/_demo_mitm/`, fora do git, e os scripts podem ser rodados quantas
  vezes quiser.
- As mensagens das demos passam pelo servidor de verdade (`/messages/send` e
  `/messages/pending`), então também aparecem no terminal do servidor.
- O `mitm_bloqueado.py` altera o `app.db` durante cada cenário e restaura os dados.
- Para começar do zero, apague essas duas pastas e os usuários correspondentes
  (ou o `app.db` inteiro).

Resultado esperado (resumo):

| Teste | Resultado |
|---|---|
| K_cifra no remetente e no destinatário | mesmo fingerprint |
| Texto claro na fila do Redis / chaves privadas no `app.db` | não / 0 |
| Curioso decifra a mensagem da fila | 🛡️ `⛔ [PRÉ-CHAVE n INDISPONÍVEL]` |
| Segredos distintos em 3 sessões | 3 de 3 |
| Mensagem antiga após 3 logins do destinatário | 🛡️ `⛔ [PRÉ-CHAVE n INDISPONÍVEL]` |
| Manobra no IV / bit-flip / troca de cifra / contador | 🛡️ `⛔ [AUTENTICAÇÃO FALHOU]` |
| Replay | 🛡️ `⛔ [REPLAY REJEITADO]` |
| Reflexão (e a tag na direção inversa) | 🛡️ pré-chave ausente / HMAC não confere |
| Grupo inconsistente | 🛡️ `⛔ [GRUPO INVÁLIDO]` |
| Mensagem forjada pelo destinatário | 🛡️ `⛔ [ASSINATURA INVÁLIDA]` |
| MITM pela API / banco / servidor impostor | 🛡️ HTTP 409/403, `⛔ [CERTIFICADO INVÁLIDO]`, TLS recusado |
| MITM com a chave da autoridade roubada | ⚠️ funciona (limite do modelo) |

O passo a passo (versão vulnerável, demais ataques, disponibilidade e o que
capturar para o relatório) está em
**[docs/DEMONSTRACOES_DE_ATAQUE.md](docs/DEMONSTRACOES_DE_ATAQUE.md)**.

---

## Estrutura do projeto

```
seguranca-informacao/
├── iniciar.ps1 / iniciar.bat  # Sobe Redis, servidor, frontend (e CLIs) com HTTPS
├── certs/                     # Certificados do mkcert (gerados localmente, não versionados)
├── vorcar.io/                 # Backend (FastAPI + uv)
│   └── app/
│       ├── main.py            # App FastAPI, CORS, lifespan (checa Redis, migra o banco)
│       ├── cli_chat.py        # Cliente de terminal
│       ├── verificar_evidencia.py # Confere a autoria de mensagens recebidas
│       ├── authority.py       # Autoridade que certifica as chaves dos usuários
│       ├── database.py        # SQLite (chaves públicas)
│       ├── redis_client.py    # Fila de mensagens offline
│       ├── security_log.py    # Logs de eventos de segurança
│       ├── attacks/           # demos dos pilares: confidencialidade, integridade e MITM
│       ├── crypto/            # blowfish, hmac, protocol (formato do protocolo v2)
│       └── routers/           # auth (desafio-resposta), keys, messages, websockets
├── frontend/                  # Frontend React + Vite
│   └── src/
│       ├── crypto/            # mesmo protocolo em TypeScript (Web Crypto)
│       ├── services/          # api.ts, websocket.ts
│       └── ...
└── docs/
    ├── DEMONSTRACOES_DE_ATAQUE.md
    └── relatorio/relatorio.tex  # Relatório (LaTeX); preencha a equipe no topo do arquivo
```

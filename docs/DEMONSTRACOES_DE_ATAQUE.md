# Demonstrações de Ataque

> Documento de apoio ao relatório da disciplina de Segurança da Informação.
> Mostra o mesmo ataque em dois momentos: contra a versão **vulnerável** (o
> ataque funciona) e contra a versão **atual** (cada passo é barrado e se vê
> qual defesa o barrou). Fecha com o limite do modelo e com os ataques à
> disponibilidade, que ficam só documentados.

## Sumário

1. [O alvo: como uma mensagem é protegida hoje](#1-o-alvo-como-uma-mensagem-é-protegida-hoje)
2. [Ataque 1: Man-in-the-Middle na troca de chaves](#2-ataque-1-man-in-the-middle-na-troca-de-chaves)
3. [Demais ataques testados](#3-demais-ataques-testados)
4. [Limites do modelo](#4-limites-do-modelo)
5. [Ataques à disponibilidade (só documentados)](#5-ataques-à-disponibilidade-só-documentados)
6. [Como rodar e o que capturar](#6-como-rodar-e-o-que-capturar)

---

## 1. O alvo: como uma mensagem é protegida hoje

Fluxo de uma mensagem de `alice` para `bob` no protocolo v2 (CLI e navegador
seguem exatamente o mesmo formato):

```
1. Cada usuário tem dois pares P-256 de longo prazo:
   IK (ECDH, identidade) e SK (ECDSA, assinatura).

2. Cadastro: POST /keys/{user} com IK, SK e uma assinatura de cadastro feita
   com a SK (prova de posse). O servidor emite um CERTIFICADO assinado pela
   autoridade do servidor sobre (nome, IK, SK).

3. Login por desafio-resposta: o servidor manda um nonce de 32 bytes; o cliente
   assina com a SK; o servidor devolve um token de sessão (1 h).

4. A cada login o cliente publica uma PRÉ-CHAVE (SPK) assinada com a SK.

5. Para falar com bob, alice busca o pacote de chaves de bob e confere:
   - o certificado da autoridade sobre (bob, IK, SK);
   - a assinatura da pré-chave com a SK certificada.
   Qualquer falha -> chaves RECUSADAS.

6. X3DH simplificado com uma chave efêmera (EK) por sessão:
   DH1 = ECDH(IK_alice, SPK_bob)  DH2 = ECDH(EK_alice, IK_bob)
   DH3 = ECDH(EK_alice, SPK_bob)
   HKDF-SHA256(DH1||DH2||DH3) -> K_cifra (16 B) + K_mac (16 B)

7. Conteúdo {texto, horário, id, grupo, assinatura ECDSA do remetente}
   cifrado com Blowfish-CBC (K_cifra).

8. HMAC-SHA256 (K_mac) sobre rótulo|remetente|destinatário|contador|EK|spk_id|IV|cifra
   (cifrar-depois-autenticar).

9. Tudo trafega por HTTPS/WSS com o certificado do mkcert.
```

Onde está no código:

| Etapa | Servidor (`vorcar.io/app`) | CLI (`cli_chat.py`) | Navegador (`frontend/src/crypto`) |
|---|---|---|---|
| Formato do protocolo | `crypto/protocol.py` | `crypto/protocol.py` | `protocol.ts` |
| Cadastro e certificado | `routers/keys_router.py`, `authority.py` | `deposit_public_key` | `identity.ts` |
| Desafio-resposta | `routers/auth_router.py` | `login` | `identity.ts` (`authenticate`) |
| Conferência das chaves | — | `fetch_bundle`, `_check_certificate` | `contacts.ts` |
| Sessão, cifra e HMAC | — | `ensure_send_session`, `encrypt_for`, `decrypt_from` | `messageCrypto.ts` |

---

## 2. Ataque 1: Man-in-the-Middle na troca de chaves

### Objetivo

Sauron quer se colocar entre Gandalf e Elrond, **ler** as mensagens em claro e
**repassá-las** sem que nenhum dos dois perceba. A ideia é fazer Gandalf receber
a chave de Sauron no lugar da de Elrond: o ECDH de Gandalf fecha então um
segredo com Sauron.

```
Gandalf  --ECDH-->  Sauron  --ECDH-->  Elrond
   S1 = sessão Gandalf<->Sauron     S2 = sessão Sauron<->Elrond

Mensagem cifrada com S1 -> Sauron decifra, lê, recifra com S2 -> repassa.
```

Há duas formas de montar o ataque:

- **Forma A, envenenar o diretório de chaves:** Sauron sobrescreve no servidor
  as chaves de Elrond (e as de Gandalf, para o repasse) pelas dele.
- **Forma B, servidor impostor:** um proxy entre o cliente e o servidor reescreve
  a resposta de `GET /keys/elrond`.

### 2.1 Antes: versão vulnerável (`attacks/mitm_demo.py`)

Até o commit `fa0a2a5`, `POST /keys/{nome}` gravava qualquer chave sob qualquer
nome, e `GET /keys/{nome}` devolvia a chave sem assinatura nem certificado. Não
havia TLS. O cliente confiava na chave que recebesse.

Resultado da execução:

```
[4] Prova de que Gandalf fechou sessão com SAURON, não com Elrond:
    cipher_key do Gandalf : b12b73eb97b692a1856f487f...
    cipher_key do Sauron  : b12b73eb97b692a1856f487f...
    --> iguais? True
[6] SAURON decifrou e leu: "Elrond, o exercito parte ao amanhecer pelo portao norte."
[7] Elrond recebeu normalmente (HMAC valido!): "Elrond, o exercito parte ..."
```

**Lição para o relatório:** o HMAC validou nos dois trechos porque Sauron tinha
a `K_mac` legítima de cada sessão. O HMAC garante integridade **desde que** o
segredo compartilhado seja autêntico; ele não autentica a chave pública. Faltava
autenticar as chaves.

### 2.2 Depois: versão atual (`attacks/mitm_bloqueado.py`)

O script repete cada tentativa de Sauron contra o sistema de hoje. Para simular
um servidor comprometido, ele edita o `app.db` diretamente e restaura tudo ao
final de cada cenário.

| # | Tentativa de Sauron | Resultado | Defesa que barrou |
|---|---|---|---|
| 1a | `POST /keys/elrond` sem token | 🛡️ HTTP 409 | Nome já cadastrado; trocar exige o token do dono |
| 1b | `POST /keys/elrond` com o token **dele** | 🛡️ HTTP 403 | O token precisa ser do dono, com assinatura da chave antiga (R2) |
| 1c | Publicar uma pré-chave para Elrond | 🛡️ HTTP 403 | Só o dono publica a própria pré-chave |
| 2a | Trocar as chaves de Elrond direto no banco | 🛡️ `⛔ [CERTIFICADO INVÁLIDO]` | O certificado não confere com as chaves novas |
| 2b | ... e forjar o certificado com outra autoridade | 🛡️ `⛔ [CERTIFICADO INVÁLIDO]` | O cliente só aceita a chave da autoridade obtida por HTTPS |
| 2c | Copiar chaves + certificado **válido** da conta de Sauron | 🛡️ `⛔ [CERTIFICADO INVÁLIDO]` | O certificado amarra o **nome** às chaves |
| 2d | Trocar só a pré-chave de Elrond pela dele | 🛡️ `⛔ [PRÉ-CHAVE INVÁLIDA]` | A pré-chave precisa da assinatura da SK certificada (R7) |
| 3 | Servidor impostor com outro certificado TLS (Forma B) | 🛡️ TLS recusado | O cliente só confia na CA do mkcert |
| 4 | Certificar as chaves dele com a **chave da autoridade roubada** | ⚠️ **funciona** | Limite do modelo (seção 4) |

Saída real da execução:

```
1) Pela API: Sauron tenta trocar as chaves de Elrond no servidor
   POST /keys/elrond sem token                                🛡️  BLOQUEADO  (HTTP 409)
   POST /keys/elrond com o token do Sauron                    🛡️  BLOQUEADO  (HTTP 403)
   POST /keys/elrond/prekey com o token do Sauron             🛡️  BLOQUEADO  (HTTP 403)
2) Servidor/banco comprometido: Sauron edita o app.db direto
   Chaves do Sauron no lugar das de Elrond                    🛡️  BLOQUEADO  (CERTIFICADO INVÁLIDO no cliente de Gandalf)
   ... + certificado assinado por OUTRA autoridade            🛡️  BLOQUEADO  (CERTIFICADO INVÁLIDO no cliente de Gandalf)
   Chaves + certificado VÁLIDO do Sauron copiados             🛡️  BLOQUEADO  (CERTIFICADO INVÁLIDO no cliente de Gandalf; o certificado amarra o NOME)
   Só a pré-chave de Elrond trocada pela do Sauron            🛡️  BLOQUEADO  (PRÉ-CHAVE INVÁLIDA)
3) Servidor impostor (Forma B): proxy no meio do caminho
   Cliente fala com um servidor de certificado autoassinado   🛡️  BLOQUEADO  (TLS recusado: certificado fora da CA do mkcert)
4) LIMITE DO MODELO: Sauron rouba a chave da autoridade
   Chaves do Sauron certificadas com a chave ROUBADA          ⚠️  FUNCIONOU  (Gandalf aceitou as chaves)
   Gandalf cifrou para "elrond"  : "Elrond, o exercito parte ao amanhecer pelo portao norte."
   Sauron decifrou               : "Elrond, o exercito parte ao amanhecer pelo portao norte."
```

No servidor, as tentativas 1a–1c aparecem como blocos `⛔ CADASTRO DE CHAVES
RECUSADO`, `⛔ TROCA DE CHAVE RECUSADA` e `⛔ PRÉ-CHAVE RECUSADA`, com o motivo.

### Por que a cadeia de confiança fecha

```
CA do mkcert (instalada na máquina)
   └─ certificado TLS do servidor          -> o cliente sabe que fala com o servidor certo
        └─ chave da autoridade (GET /authority, por HTTPS)
             └─ certificado de (nome, IK, SK) de cada usuário
                  └─ pré-chave assinada com a SK   -> X3DH com as chaves certas
```

Quebrar qualquer elo exige uma chave privada que Sauron não tem: a da CA, a do
TLS, a da autoridade ou a SK de Elrond.

---

## 3. Demais ataques testados

Todos foram executados contra a versão atual (CLI e navegador) e estão
**bloqueados**. O log citado é o que aparece no cliente vítima (`⛔`) ou no
servidor. Os de confidencialidade e integridade podem ser reproduzidos com
`attacks/confidencialidade_demo.py` e `attacks/integridade_demo.py` (seção 6).

| Ataque | Como foi feito | Resultado / log | Pilar |
|---|---|---|---|
| Entrar como outro usuário sem a chave privada | Pedir desafio como `bob` e assinar com outra chave | `⛔ AUTENTICAÇÃO FALHOU` (servidor) | Autenticação |
| Reusar um desafio já respondido | Reenviar a mesma resposta | Recusado: nonce de uso único (GETDEL) e validade de 60 s | Autenticação |
| Assinatura de outro contexto | Usar uma assinatura de cadastro como resposta ao desafio | Recusado: separação de contexto (`vorcar-auth-v1`) | Autenticação |
| Conectar ao WebSocket sem token / com token vencido | Abrir `/ws` e mandar `AUTH` inválido | Fechado com código 4401 | Autenticação |
| Adulterar a cifra (bit-flip) | Trocar 1 bit do texto cifrado | `⛔ [AUTENTICAÇÃO FALHOU]`: HMAC não confere, nada é decifrado | Integridade |
| Alterar o contador | Mudar `ctr` no pacote | `⛔ [AUTENTICAÇÃO FALHOU]`: o contador está no HMAC | Integridade |
| Replay | Reenviar um pacote já entregue | `⛔ [REPLAY REJEITADO]` | Integridade |
| Troca de cifra | Cifra de uma mensagem com a tag de outra | `⛔ [AUTENTICAÇÃO FALHOU]` | Integridade |
| Reflexão | Devolver ao remetente o pacote que ele mandou | Recusado: a pré-chave citada não é dele; e a tag não confere na direção inversa, mesmo com a K_mac correta | Integridade |
| Grupo forjado | Pacote com lista de membros que não bate com o id | `⛔ [GRUPO INVÁLIDO]` | Integridade |
| Mensagem forjada pelo destinatário | Bob cria uma "mensagem de Alice" com a chave de sessão | `⛔ [ASSINATURA INVÁLIDA]`: falta a assinatura ECDSA de Alice | Autenticação / não-repúdio |
| Evidência adulterada | Editar `bob_evidencias.jsonl` | `verificar_evidencia.py` marca ❌ | Não-repúdio |
| Pré-chave antiga (após 3 logins do destinatário) | Mensagem cifrada com pré-chave descartada | `⛔ [PRÉ-CHAVE INDISPONÍVEL]` (sigilo futuro) | Confidencialidade |
| Espionar a rede | Capturar o tráfego entre cliente e servidor | Só bytes cifrados pelo TLS; o token não aparece | Confidencialidade |

**Maleabilidade do CBC (parte 1 do `integridade_demo.py`):** sem HMAC, inverter
4 bits do IV transforma `"R$100,00 para o Sam"` em `"R$900,00 para o Sam"` sem
conhecer a chave. Com HMAC, a mesma manobra é descartada antes de decifrar.

---

## 4. Limites do modelo

Documentar o que **não** está coberto é tão importante quanto as defesas.

| Limite | Consequência | Mitigação possível |
|---|---|---|
| **A autoridade do servidor é confiável** (cenário 4 acima) | Quem tiver o `server_authority.pem` certifica chaves falsas e faz o MITM sem ser detectado | Guardar a chave da autoridade fora do servidor web (HSM ou máquina separada); transparência de chaves (log público e auditável dos certificados); verificação manual opcional, como camada extra |
| Token de sessão do tipo *bearer* (1 h) | Quem roubar o token age como o usuário até ele expirar (mas não decifra mensagens) | Validade menor; amarrar o token à conexão TLS |
| Identidade presa ao dispositivo | Perder as chaves é perder o nome | Processo de recuperação (por exemplo, chave de recuperação impressa) |
| Sem *ratchet* por mensagem | Uma `K_cifra` vazada expõe a sessão inteira | Double Ratchet (como o Signal) |
| Blowfish (bloco de 64 bits) | Limite de volume por chave (Sweet32) | Exigência do trabalho; AES-GCM em produção |
| Metadados no servidor | Ele vê quem manda para quem e quando, no momento do envio | Inerente a um servidor de entrega; o histórico **não** fica mais guardado no servidor |

---

## 5. Ataques à disponibilidade (só documentados)

Por decisão do grupo, a disponibilidade não será implementada; os pontos abaixo
entram no relatório como análise.

| Ataque / falha | Situação | O que seria preciso |
|---|---|---|
| Ocupar o nome de outro usuário, ler a fila ou deslogá-lo | ✅ resolvido pela autenticação | — |
| Mensagens para quem está off-line | ✅ fila no Redis, entregue no próximo login | — |
| Inundar `/auth/challenge` ou o WebSocket | ❌ sem limite de taxa | Limite por IP e por usuário (ex.: no Redis) |
| Encher a fila off-line de alguém | ❌ fila sem teto nem expiração | Tamanho máximo por mensagem e por fila; expiração (TTL) |
| JSON inválido no WebSocket | ❌ derruba a conexão do próprio remetente (`json.loads` sem tratamento no `websockets_router.py`) | Validar e descartar o quadro inválido |
| Redis ou servidor fora do ar | ❌ pontos únicos de falha; sem backup | Réplicas, monitoramento, backup do `app.db` |
| Sigilo futuro × disponibilidade | ⚠️ mensagem esperando na fila enquanto o destinatário faz 3 logins se perde | Guardar mais pré-chaves ou pré-chaves de uso único |
| Caso real: console do Windows congelando o servidor | ⚠️ ao selecionar texto na janela, o processo pausa | Rodar como serviço; o `iniciar.ps1` já desliga a Edição Rápida |

---

## 6. Como rodar e o que capturar

### Versão atual

Com o servidor e o Redis no ar (`iniciar.bat`), a partir de `vorcar.io/app`:

```powershell
cd vorcar.io\app
uv run python attacks\confidencialidade_demo.py   # pilar confidencialidade
uv run python attacks\integridade_demo.py         # pilar integridade
uv run python attacks\mitm_bloqueado.py           # pilar autenticação (MITM)
```

- Os personagens são criados na primeira execução: frodo, sam e pippin
  (`attacks/_demo_pilares/`) e gandalf, elrond e sauron (`attacks/_demo_mitm/`),
  ambos fora do git.
- O script altera o `app.db` só durante cada cenário e restaura os dados.
- O cenário 4 lê o `server_authority.pem` da mesma pasta, simulando o roubo.

### Versão vulnerável

```powershell
git worktree add ..\vorcar-v1 fa0a2a5
cd ..\vorcar-v1\vorcar.io\app
uv run uvicorn main:app --port 8000      # sem TLS; pare antes o servidor atual
# em outro terminal, na mesma pasta:
uv run python -m attacks.mitm_demo
```

Ao terminar: `git worktree remove ..\vorcar-v1`.

### O que capturar para o relatório

0. **Confidencialidade e integridade:** a saída completa dos dois scripts. Ela
   já está organizada em cenas numeradas, cada uma com o resultado.

1. **Antes:** a saída do `mitm_demo.py` com `iguais? True` e a mensagem lida por
   Sauron. Mostra que o HMAC sozinho não basta.
2. **Depois:** a saída do `mitm_bloqueado.py` (a tabela de 🛡️) e, ao lado, os
   blocos `⛔` no terminal do servidor.
3. **Cadeia de confiança:** o log `🏛️ [AUTORIDADE DO SERVIDOR]` no servidor e
   `[AUTORIDADE DO SERVIDOR] chave obtida` / `[CONTATO NOVO] ... chaves
   certificadas` no cliente.
4. **Limite:** o cenário 4, com a conclusão de que a confiança foi transferida
   para a autoridade e precisa ser protegida.
5. **Navegador:** o banner "⛔ Certificado inválido" na conversa, com o envio
   desabilitado, quando as chaves do contato forem adulteradas no banco.

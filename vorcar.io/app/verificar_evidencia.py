"""
verificar_evidencia.py - Verifica a autoria de mensagens recebidas (R6).

Qualquer pessoa pode rodar este script sobre o arquivo de evidências de um
usuário: ele confere a assinatura ECDSA de cada mensagem com a chave pública
de assinatura do remetente. Não precisa de nenhuma chave privada nem de
chave de sessão.

Uso:
  python verificar_evidencia.py bob_evidencias.jsonl            (todas)
  python verificar_evidencia.py bob_evidencias.jsonl 3          (só a linha 3)

Compare o fingerprint exibido com o número de segurança / fingerprint que o
remetente mostra no próprio terminal: se baterem, a mensagem só pode ter sido
assinada por ele.
"""

import base64
import hashlib
import json
import sys

from crypto import protocol as P


def fp(data: bytes) -> str:
  h = hashlib.sha256(data).hexdigest()[:16]
  return ":".join(h[i:i + 4] for i in range(0, 16, 4))


def verificar(registro: dict) -> bool:
  chave = base64.b64decode(registro["chave_assinatura_remetente"])
  assinatura = base64.b64decode(registro["assinatura"])
  mensagem = P.content_signature_message(
      registro["remetente"], registro["destinatario"], registro["msg_id"],
      registro["timestamp"], registro["texto"], registro.get("grupo", ""),
      registro.get("membros", []),
  )
  return P.ecdsa_verify(chave, mensagem, assinatura)


def main() -> int:
  if len(sys.argv) < 2:
    print(__doc__)
    return 2
  with open(sys.argv[1], encoding="utf-8") as f:
    registros = [json.loads(linha) for linha in f if linha.strip()]
  linhas = range(1, len(registros) + 1)
  if len(sys.argv) > 2:
    linhas = [int(sys.argv[2])]

  falhas = 0
  for n in linhas:
    r = registros[n - 1]
    ok = verificar(r)
    falhas += not ok
    chave = base64.b64decode(r["chave_assinatura_remetente"])
    grupo = f" [grupo {r['grupo']}]" if r.get("grupo") else ""
    print(f"{'✅' if ok else '❌'} linha {n}: {r['remetente']} -> {r['destinatario']}{grupo} "
          f"às {r['timestamp']}: \"{r['texto']}\"")
    print(f"   assinada pela chave ECDSA fp {fp(chave)} "
          f"({'ASSINATURA VÁLIDA' if ok else 'ASSINATURA INVÁLIDA: conteúdo ou autoria adulterados'})")
  return 1 if falhas else 0


if __name__ == "__main__":
  sys.exit(main())

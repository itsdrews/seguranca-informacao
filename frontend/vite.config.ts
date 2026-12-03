import fs from 'node:fs'
import path from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// Certificado do mkcert gerado na raiz do repositório (ver README / iniciar.ps1)
const certDir = path.resolve(import.meta.dirname, '..', 'certs')
const certFile = path.join(certDir, 'localhost.pem')
const keyFile = path.join(certDir, 'localhost-key.pem')
const hasCert = fs.existsSync(certFile) && fs.existsSync(keyFile)

if (!hasCert) {
  console.warn(
    '\n⚠️  Certificado não encontrado em certs/: o frontend vai rodar SEM TLS (http).\n' +
    '   Gere com o iniciar.ps1 ou com os comandos do mkcert no README.\n'
  )
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    https: hasCert
      ? { cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile) }
      : undefined,
  },
})

<#
.SYNOPSIS
  Sobe todos os serviços do Chat E2E com HTTPS/WSS: Redis (Docker),
  servidor FastAPI e frontend Vite, cada um na sua janela.

.DESCRIPTION
  1. Confere as ferramentas (docker, uv, node, npm, mkcert);
  2. Gera os certificados TLS com o mkcert em certs\ (só na primeira vez);
  3. Sobe o Redis no Docker e espera ele responder;
  4. Instala as dependências (uv sync / npm install, se faltarem);
  5. Abre o servidor em https://localhost:8000 e o frontend em https://localhost:5173;
  6. Opcionalmente abre clientes CLI (-Clientes alice,bob).

.PARAMETER Clientes
  Usuários para abrir um cliente de terminal cada. Ex.: -Clientes alice,bob

.PARAMETER SemFrontend
  Não sobe o frontend (só Redis, servidor e clientes CLI).

.PARAMETER SemNavegador
  Não abre o navegador no final.

.EXAMPLE
  .\iniciar.ps1
  .\iniciar.ps1 -Clientes alice,bob
  iniciar.bat -Clientes alice,bob
#>
param(
  [string[]]$Clientes = @(),
  [switch]$SemFrontend,
  [switch]$SemNavegador
)

# "Continue": no Windows PowerShell 5.1, com "Stop", qualquer texto que docker/uv/npm
# escrevam em stderr vira erro fatal. Os passos conferem $LASTEXITCODE um a um.
$ErrorActionPreference = "Continue"
$Raiz  = $PSScriptRoot
$Certs = Join-Path $Raiz "certs"
$App   = Join-Path $Raiz "vorcar.io\app"
$Front = Join-Path $Raiz "frontend"

# "-Clientes alice,bob" vindo do .bat chega como um texto só: separa pelas vírgulas
$Clientes = @($Clientes | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

function Passo([string]$texto) { Write-Host "`n==> $texto" -ForegroundColor Cyan }
function Ok([string]$texto)    { Write-Host "    [ok] $texto" -ForegroundColor Green }
function Falha([string]$texto) {
  Write-Host "    [erro] $texto" -ForegroundColor Red
  Read-Host "Pressione Enter para sair" | Out-Null
  exit 1
}

# Desliga a "Edição Rápida" (QuickEdit) do console. Com ela ligada, um clique ou uma
# seleção de texto na janela coloca o console em modo "Selecionar" e PAUSA o programa
# na próxima escrita na tela: o servidor congela e as requisições dão ERR_TIMED_OUT.
$DesligarQuickEdit = @'
Add-Type -Namespace Win32 -Name ConsoleMode -MemberDefinition '[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int h); [DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr h, out uint m); [DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr h, uint m);'
$entrada = [Win32.ConsoleMode]::GetStdHandle(-10)
[uint32]$modo = 0
if ([Win32.ConsoleMode]::GetConsoleMode($entrada, [ref]$modo)) {
  # 0x40 = ENABLE_QUICK_EDIT_MODE (desliga); 0x80 = ENABLE_EXTENDED_FLAGS (obrigatório)
  [void][Win32.ConsoleMode]::SetConsoleMode($entrada, [uint32](($modo -band (-bnot 0x40)) -bor 0x80))
}
'@

# Abre um comando numa nova janela do PowerShell, com título e sem QuickEdit.
# -EncodedCommand evita qualquer problema de aspas com caminhos com espaço/acento.
function Nova-Janela([string]$titulo, [string]$pasta, [string]$comando) {
  $script = $DesligarQuickEdit + "`n`$Host.UI.RawUI.WindowTitle = '$titulo'`n" + $comando
  $codificado = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
  Start-Process powershell -WorkingDirectory $pasta `
    -ArgumentList "-NoExit", "-NoProfile", "-EncodedCommand", $codificado | Out-Null
}

# ---------------------------------------------------------------- ferramentas
Passo "Verificando ferramentas"

# Node instalado pelo fnm: ele só entra no PATH depois do "fnm env", que normalmente
# roda no perfil do PowerShell (e este script roda sem perfil). Ativa aqui; as
# janelas abertas depois herdam o mesmo PATH.
if (-not (Get-Command node -ErrorAction SilentlyContinue) -and (Get-Command fnm -ErrorAction SilentlyContinue)) {
  Write-Host "    node não está no PATH; ativando pelo fnm..."
  fnm env --shell powershell | Out-String | Invoke-Expression
  if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    fnm use default *> $null
  }
  if (Get-Command node -ErrorAction SilentlyContinue) {
    Ok "node $(node --version) ativado pelo fnm"
  } else {
    Falha "o fnm não tem uma versão padrão. Rode 'fnm list' e depois 'fnm default <versão>'."
  }
}

foreach ($ferramenta in "docker", "uv", "node", "npm", "mkcert") {
  if (-not (Get-Command $ferramenta -ErrorAction SilentlyContinue)) {
    Falha "'$ferramenta' não encontrado no PATH. Veja os pré-requisitos no README."
  }
}
Ok "docker, uv, node, npm e mkcert encontrados"

# ---------------------------------------------------------------- certificados
Passo "Certificados TLS (mkcert)"
New-Item -ItemType Directory -Force -Path $Certs | Out-Null
$Cert = Join-Path $Certs "localhost.pem"
$Chave = Join-Path $Certs "localhost-key.pem"
$CA = Join-Path $Certs "rootCA.pem"

if (-not (Test-Path $Cert) -or -not (Test-Path $Chave)) {
  Write-Host "    Instalando a autoridade local do mkcert (o Windows pode pedir confirmação)..."
  & mkcert -install
  if ($LASTEXITCODE -ne 0) { Falha "mkcert -install falhou." }

  & mkcert -cert-file $Cert -key-file $Chave localhost 127.0.0.1 ::1
  if ($LASTEXITCODE -ne 0) { Falha "mkcert não conseguiu gerar o certificado." }
  Ok "certificado gerado para localhost, 127.0.0.1 e ::1"
} else {
  Ok "certificado já existe em certs\"
}

# O CLI (Python) não usa o repositório de certificados do Windows:
# ele confia na autoridade do mkcert copiada para certs\rootCA.pem
$CaRoot = (& mkcert -CAROOT | Out-String).Trim()
try {
  Copy-Item (Join-Path $CaRoot "rootCA.pem") $CA -Force -ErrorAction Stop
} catch {
  Falha "não encontrei a autoridade do mkcert em '$CaRoot'."
}
Ok "autoridade do mkcert copiada para certs\rootCA.pem (usada pelo CLI)"

# ---------------------------------------------------------------- Redis
Passo "Redis (Docker)"
docker info *> $null
if ($LASTEXITCODE -ne 0) { Falha "o Docker não está rodando. Abra o Docker Desktop e tente de novo." }

$existe = docker ps -a --filter "name=^redis$" --format "{{.Names}}"
if ($existe) {
  docker start redis | Out-Null
} else {
  docker run -d --name redis -p 6379:6379 redis | Out-Null
}

$redisOk = $false
for ($i = 0; $i -lt 30; $i++) {
  $resposta = docker exec redis redis-cli ping 2>$null
  if ($resposta -eq "PONG") { $redisOk = $true; break }
  Start-Sleep -Seconds 1
}
if (-not $redisOk) { Falha "o Redis não respondeu em 30 s." }
Ok "Redis respondendo na porta 6379"

# ---------------------------------------------------------------- dependências
Passo "Dependências"
Push-Location (Join-Path $Raiz "vorcar.io")
uv sync
$uvOk = $LASTEXITCODE -eq 0
Pop-Location
if (-not $uvOk) { Falha "uv sync falhou." }
Ok "backend (uv sync)"

if (-not $SemFrontend) {
  if (-not (Test-Path (Join-Path $Front "node_modules"))) {
    Push-Location $Front
    npm install
    $npmOk = $LASTEXITCODE -eq 0
    Pop-Location
    if (-not $npmOk) { Falha "npm install falhou." }
  }
  Ok "frontend (node_modules)"
}

# ---------------------------------------------------------------- servidor
Passo "Servidor FastAPI (HTTPS)"
Nova-Janela "Servidor - FastAPI (HTTPS)" $App `
  "uv run uvicorn main:app --reload --ssl-certfile ..\..\certs\localhost.pem --ssl-keyfile ..\..\certs\localhost-key.pem"

# A checagem usa o Python (como o CLI), e não o Invoke-WebRequest: o cliente HTTPS
# do Windows PowerShell 5.1 (.NET Framework) falha na negociação TLS em algumas
# máquinas ("Erro inesperado em um envio"), mesmo com o servidor funcionando.
# De quebra, confere o certificado com a mesma autoridade que o CLI usa.
$checagem = "import ssl, urllib.request; " +
            "ctx = ssl.create_default_context(cafile=r'$CA'); " +
            "urllib.request.urlopen('https://127.0.0.1:8000/', context=ctx, timeout=3)"
$servidorOk = $false
$ultimoErro = ""
Push-Location $App
for ($i = 0; $i -lt 90; $i++) {
  # "$_" transforma cada linha de stderr (que o PS 5.1 embrulha como erro) em texto puro
  $saida = @(& uv run --quiet python -c $checagem 2>&1 | ForEach-Object { "$_" } | Where-Object { $_.Trim() })
  if ($LASTEXITCODE -eq 0) { $servidorOk = $true; break }
  if ($saida.Count -gt 0) { $ultimoErro = $saida[-1] }
  Start-Sleep -Seconds 1
}
Pop-Location

if (-not $servidorOk) {
  $portaAberta = Test-NetConnection 127.0.0.1 -Port 8000 -InformationLevel Quiet -WarningAction SilentlyContinue
  if ($portaAberta) {
    Falha ("o servidor está no ar, mas a conexão HTTPS falhou: $ultimoErro`n" +
           "    Se aparecer CERTIFICATE_VERIFY_FAILED: o certs\rootCA.pem não é a autoridade que " +
           "emitiu o certificado. Apague a pasta certs\ e rode o script de novo como administrador.")
  } else {
    Falha ("o servidor não abriu a porta 8000 em 90 s. O erro está na janela " +
           "'Servidor - FastAPI (HTTPS)' (último erro aqui: $ultimoErro).")
  }
}
Ok "https://localhost:8000 (certificado verificado com certs\rootCA.pem)"

# ---------------------------------------------------------------- frontend
if (-not $SemFrontend) {
  Passo "Frontend Vite (HTTPS)"
  Nova-Janela "Frontend - Vite (HTTPS)" $Front "npm run dev"
  Ok "https://localhost:5173"
}

# ---------------------------------------------------------------- clientes CLI
foreach ($nome in $Clientes) {
  Passo "Cliente CLI: $nome"
  Nova-Janela "CLI - $nome" $App "uv run cli_chat.py $nome"
  Ok "janela aberta"
}

if (-not $SemFrontend -and -not $SemNavegador) {
  Start-Sleep -Seconds 5   # tempo para o Vite subir
  Start-Process "https://localhost:5173"
}

Write-Host ""
Write-Host "Tudo no ar:" -ForegroundColor Green
Write-Host "  Servidor : https://localhost:8000  (documentação em /docs)"
if (-not $SemFrontend) { Write-Host "  Frontend : https://localhost:5173" }
Write-Host "  CLI      : cd vorcar.io\app ; uv run cli_chat.py <usuario>"
Write-Host ""
Write-Host "Para encerrar: feche as janelas abertas e rode 'docker stop redis'."

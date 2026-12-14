<#
    sincronizar-ad.ps1 - envia a lista de computadores do dominio para o Painel
    TopDesk. Versao para AGENDAMENTO: nao pede parametro nenhum.

    Roda como SYSTEM (conta de computador), que ja tem leitura no AD.
    Nao precisa de RSAT: usa ADSI.

    ONDE RODAR
        Em UMA maquina por dominio - de preferencia o proprio controlador de
        dominio ou um servidor sempre ligado. Nao faz sentido agendar na frota
        inteira: todas enviariam a mesma lista.

    LOG
        %ProgramData%\TopDesk\sincronizar-ad.log  (mantem os ultimos 500 KB)

    O TOKEN ABAIXO E RESTRITO: so importa lista de AD. Nao suspende maquina,
    nao emite licenca, nao abre o painel. Pode ficar em servidor de cliente.
#>

[CmdletBinding()]
param(
    # Dá para sobrescrever na linha de comando, mas o padrao ja serve.
    [string] $Painel = 'https://delexone.delexinformatica.com',
    [string] $Token  = 'TEW5MmfpFxgAb0P3Z1S2HJGvzCtIQ4yYrdRNl8Dk',
    [string] $Dominio,
    [string] $Raiz,
    [switch] $SomenteListar
)

$ErrorActionPreference = 'Stop'

# O Windows PowerShell 5.1 ainda negocia TLS 1.0/1.1 por padrao em alguns
# servidores, e o proxy so aceita 1.2 para cima: sem isto o Invoke-RestMethod
# falha com "conexao subjacente foi fechada".
try {
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

# ---- log ---------------------------------------------------------------
$LogDir = Join-Path $env:ProgramData 'TopDesk'
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
$LogFile = Join-Path $LogDir 'sincronizar-ad.log'
if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 500KB)) {
    Move-Item $LogFile "$LogFile.old" -Force -ErrorAction SilentlyContinue
}
function Log([string]$m) {
    $linha = "{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m
    Write-Host $linha
    try { Add-Content -Path $LogFile -Value $linha -Encoding UTF8 } catch {}
}

Log "===== inicio | host=$env:COMPUTERNAME identidade=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) ====="

# ---- confere o endereco antes de varrer o AD ---------------------------
if ($Painel -notmatch '^https?://') { $Painel = "http://$Painel" }
try { $uri = [Uri]$Painel } catch { Log "[ERRO] Painel invalido: $Painel"; exit 1 }
if ($uri.Scheme -eq 'http' -and $Painel -notmatch ':\d+') {
    Log "[ERRO] Faltou a porta. Use http://$($uri.Host):21114"
    exit 1
}
try {
    Invoke-RestMethod -Uri "$($Painel.TrimEnd('/'))/health" -TimeoutSec 20 | Out-Null
    Log "Painel acessivel: $Painel"
} catch {
    Log "[ERRO] Painel nao respondeu: $($_.Exception.Message)"
    # Timeout aqui quase sempre e firewall de saida, nao painel fora do ar.
    # A 443 costuma passar onde a 21114 e barrada.
    $porta = if ($uri.Port -gt 0) { $uri.Port } else { if ($uri.Scheme -eq 'https') { 443 } else { 80 } }
    try {
        $t = Test-NetConnection -ComputerName $uri.Host -Port $porta -WarningAction SilentlyContinue
        Log "       TCP $($uri.Host):$porta alcancavel = $($t.TcpTestSucceeded)"
        if (-not $t.TcpTestSucceeded) {
            Log "       Saida bloqueada para essa porta. Tente -Painel 'https://$($uri.Host)'"
        }
    } catch { Log "       (Test-NetConnection indisponivel neste Windows)" }
    exit 1
}

# ---- descobre o dominio -------------------------------------------------
if (-not $Raiz) {
    try { $Raiz = ([ADSI]"LDAP://RootDSE").defaultNamingContext } catch {}
    if (-not $Raiz) { Log "[ERRO] Nao consegui descobrir o dominio. Esta maquina esta no AD?"; exit 1 }
}
if (-not $Dominio) { $Dominio = ($Raiz -replace 'DC=','' -replace ',','.').ToLower() }
Log "Dominio: $Dominio   Raiz: $Raiz"

# ---- coleta -------------------------------------------------------------
$ds = New-Object System.DirectoryServices.DirectorySearcher
$ds.SearchRoot = [ADSI]"LDAP://$Raiz"
# Exclui contas desabilitadas (bit 2 de userAccountControl).
$ds.Filter = "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
$ds.PageSize = 1000
$ds.PropertiesToLoad.Add("name") | Out-Null

$maquinas = @()
foreach ($r in $ds.FindAll()) { $maquinas += [string]$r.Properties["name"][0] }
$maquinas = $maquinas | Where-Object { $_ } | Sort-Object -Unique
Log "Maquinas encontradas: $($maquinas.Count)"

if ($maquinas.Count -eq 0) {
    # Lista vazia APAGARIA o dominio no painel: melhor parar aqui.
    Log "[ERRO] Nenhuma maquina encontrada; nada sera enviado."
    exit 1
}
if ($SomenteListar) {
    $maquinas | ForEach-Object { Log "   $_" }
    Log "-SomenteListar: nada foi enviado."
    exit 0
}

# ---- envia --------------------------------------------------------------
$corpo = @{ dominio = $Dominio; hostnames = $maquinas } | ConvertTo-Json -Depth 3 -Compress
$url = "$($Painel.TrimEnd('/'))/api/painel/ad-sync?token=$([uri]::EscapeDataString($Token))"
try {
    $resp = Invoke-RestMethod -Uri $url -Method Post -ContentType 'application/json' -Body $corpo -TimeoutSec 60
    Log "[OK] Painel registrou $($resp.total) maquina(s) para $Dominio."
} catch {
    Log "[ERRO] Falha ao enviar: $($_.Exception.Message)"
    if ($_.Exception.Response) {
        Log "[ERRO] HTTP $([int]$_.Exception.Response.StatusCode)  (401 = token errado)"
    }
    exit 1
}
Log "===== fim ====="

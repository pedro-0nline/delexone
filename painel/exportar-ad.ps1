<#
    exportar-ad.ps1 - envia a lista de computadores do dominio para o Painel TopDesk.

    Maquinas cujo hostname consta nessa lista ficam automaticamente autorizadas.
    As demais dependem de licenca com prazo.

    Nao precisa de RSAT: usa ADSI, disponivel em qualquer maquina no dominio.
    Rode com um usuario que consiga ler o AD (qualquer usuario do dominio serve).

    USO
        .\exportar-ad.ps1 -Painel "https://delexone.delexinformatica.com" -Token "SEU_TOKEN"

        Para outro dominio, rode de uma maquina daquele dominio, ou informe:
        .\exportar-ad.ps1 -Painel ... -Token ... -Dominio "cei.local" -Raiz "DC=cei,DC=local"

    AGENDAR (recomendado, para pegar maquinas novas do AD)
        Agendador de Tarefas > Criar Tarefa > diaria
        Programa : powershell.exe
        Argumentos: -NoProfile -ExecutionPolicy Bypass -File "C:\scripts\exportar-ad.ps1" -Painel "..." -Token "..."
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $Painel,
    [Parameter(Mandatory = $true)][string] $Token,
    [string] $Dominio,
    [string] $Raiz,
    [switch] $SomenteListar
)

$ErrorActionPreference = 'Stop'

# ---- log em arquivo, ao lado do script -------------------------------------
$LogFile = Join-Path (Split-Path -Parent $PSCommandPath) 'exportar-ad.log'
function Log([string]$m) {
    $linha = "{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m
    Write-Host $linha
    try { Add-Content -Path $LogFile -Value $linha -Encoding UTF8 } catch {}
}
Log "===== inicio | host=$env:COMPUTERNAME usuario=$env:USERNAME ====="

# ---- normaliza e confere o endereco do painel -------------------------------
# Sem esquema, o PowerShell assume http:// na porta 80 - que costuma ser outro
# servico (proxy reverso) e devolve 502. Melhor falhar aqui do que depois de
# listar centenas de maquinas.
if ($Painel -notmatch '^https?://') {
    Log "Endereco sem esquema; assumindo http://"
    $Painel = "http://$Painel"
}
try { $uri = [Uri]$Painel } catch { Log "[ERRO] -Painel invalido: $Painel"; exit 1 }
if ($uri.Scheme -eq 'http' -and $Painel -notmatch ':\d+') {
    Log "[ERRO] Faltou a porta. O painel escuta na 21114."
    Log "       Use: -Painel `"http://$($uri.Host):21114`""
    exit 1
}

# Confere que o painel responde ANTES de varrer o AD.
try {
    $h = Invoke-RestMethod -Uri "$($Painel.TrimEnd('/'))/health" -TimeoutSec 15
    Log "Painel respondeu em /health: ok"
} catch {
    Log "[ERRO] O painel nao respondeu em $Painel/health"
    Log "       $($_.Exception.Message)"
    Log "       Confira endereco, porta e se esta maquina alcanca o servidor."
    exit 1
}


if (-not $Raiz) {
    $Raiz = ([ADSI]"LDAP://RootDSE").defaultNamingContext
    if (-not $Raiz) { throw "Nao consegui descobrir o dominio. Informe -Raiz e -Dominio." }
}
if (-not $Dominio) {
    $Dominio = ($Raiz -replace 'DC=', '' -replace ',', '.').ToLower()
}

Log "Dominio : $Dominio"
Log "Raiz    : $Raiz"
Log "Painel  : $Painel"

$ds = New-Object System.DirectoryServices.DirectorySearcher
$ds.SearchRoot = [ADSI]"LDAP://$Raiz"
# Exclui contas desabilitadas (bit 2 de userAccountControl).
$ds.Filter = "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
$ds.PageSize = 1000
$ds.PropertiesToLoad.Add("name") | Out-Null

$hosts = @()
foreach ($r in $ds.FindAll()) { $hosts += [string]$r.Properties["name"][0] }
$hosts = $hosts | Where-Object { $_ } | Sort-Object -Unique

Log "Maquinas encontradas: $($hosts.Count)"
$hosts | ForEach-Object { Log "   $_" }
if ($hosts.Count -eq 0) {
    Log "[ERRO] Nenhuma maquina encontrada. Esta maquina esta no dominio certo?"
    Log "       Rode de dentro do dominio alvo, ou informe -Dominio e -Raiz."
    exit 1
}

if ($SomenteListar) { Log "-SomenteListar: nada foi enviado."; return }

$corpo = @{ dominio = $Dominio; hostnames = $hosts } | ConvertTo-Json -Depth 3 -Compress
$url = "$($Painel.TrimEnd('/'))/api/painel/ad-sync?token=$([uri]::EscapeDataString($Token))"

Log "Enviando $($hosts.Count) maquina(s) para o painel..."
try {
    $resp = Invoke-RestMethod -Uri $url -Method Post -ContentType 'application/json' -Body $corpo -TimeoutSec 30
    Log "[OK] O painel registrou $($resp.total) maquina(s) para $Dominio."
} catch {
    Log "[ERRO] Falha ao enviar: $($_.Exception.Message)"
    if ($_.Exception.Response) {
        try {
            $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
            Log "[ERRO] Resposta do painel: $($sr.ReadToEnd())"
        } catch {}
        Log "[ERRO] Codigo HTTP: $([int]$_.Exception.Response.StatusCode)"
        Log "       401 = token errado.  404 = painel desatualizado."
    } else {
        Log "       Sem resposta HTTP: verifique se esta maquina alcanca $Painel"
    }
    exit 1
}
Log "===== fim ====="


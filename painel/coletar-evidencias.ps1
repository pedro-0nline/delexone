<#
.SYNOPSIS
    Coleta evidencias de acesso remoto indevido em uma maquina com TopDesk.

.DESCRICAO
    Roda NA MAQUINA investigada (ex.: tpo), como Administrador. Nao altera nada:
    so le, copia e compacta. A saida e um .zip para analisar fora da maquina.

    Cobre o que o painel nao ve: o que aconteceu DENTRO do Windows durante a
    sessao remota - logons, desbloqueios de tela, servicos criados, programas
    instalados, executaveis rodados, arquivos mexidos.

.EXEMPLO
    .\coletar-evidencias.ps1
    .\coletar-evidencias.ps1 -Inicio '2026-11-09' -Fim '2026-11-11'
    .\coletar-evidencias.ps1 -Inicio '2026-11-09' -Fim '2026-11-11' -Saida 'D:\casos'
#>

[CmdletBinding()]
param(
    [string]$Inicio = '2026-11-09',
    [string]$Fim    = '2026-11-11',
    [string]$Saida  = 'C:\coleta-topdesk'
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$erros = @()

# ------------------------------------------------------------------ preparo
$dtIni = [datetime]::Parse($Inicio)
$dtFim = [datetime]::Parse($Fim)
$carimbo = Get-Date -Format 'yyyyMMdd-HHmmss'
$dest = Join-Path $Saida ("{0}-{1}" -f $env:COMPUTERNAME, $carimbo)
New-Item -ItemType Directory -Path $dest -Force | Out-Null

$admin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Secao($nome) {
    Write-Host ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $nome) -ForegroundColor Cyan
}

function Salvar($objeto, $arquivo) {
    $caminho = Join-Path $dest $arquivo
    if ($null -eq $objeto) { "(nada encontrado)" | Out-File $caminho -Encoding utf8; return }
    $objeto | Format-Table -AutoSize | Out-String -Width 500 |
        Out-File $caminho -Encoding utf8
}

function Eventos($log, $ids, $arquivo, $rotulo) {
    try {
        $filtro = @{ LogName = $log; StartTime = $dtIni; EndTime = $dtFim }
        if ($ids) { $filtro['Id'] = $ids }
        $ev = Get-WinEvent -FilterHashtable $filtro -ErrorAction Stop
    } catch {
        "(sem eventos de $rotulo no periodo, ou log indisponivel: $($_.Exception.Message))" |
            Out-File (Join-Path $dest $arquivo) -Encoding utf8
        return
    }
    $ev | Sort-Object TimeCreated |
        Select-Object TimeCreated, Id, LevelDisplayName, Message |
        Format-List | Out-String -Width 500 |
        Out-File (Join-Path $dest $arquivo) -Encoding utf8
    Write-Host ("    {0}: {1} evento(s)" -f $rotulo, $ev.Count)
}

Write-Host ""
Write-Host "Coleta de evidencias - TopDesk" -ForegroundColor Yellow
Write-Host ("Maquina : {0}" -f $env:COMPUTERNAME)
Write-Host ("Periodo : {0:dd/MM/yyyy HH:mm} a {1:dd/MM/yyyy HH:mm}" -f $dtIni, $dtFim)
Write-Host ("Saida   : {0}" -f $dest)
if (-not $admin) {
    Write-Host "AVISO: sem privilegio de Administrador - o log de Seguranca nao sera lido." -ForegroundColor Red
}
Write-Host ""

# -------------------------------------------------------------- 1. sistema
Secao "Resumo do sistema"
$os = Get-CimInstance Win32_OperatingSystem
@(
    "Maquina.......: $env:COMPUTERNAME"
    "Dominio.......: $((Get-CimInstance Win32_ComputerSystem).Domain)"
    "SO............: $($os.Caption) $($os.Version) build $($os.BuildNumber)"
    "Ultimo boot...: $($os.LastBootUpTime)"
    "Coletado em...: $(Get-Date)"
    "Coletado por..: $env:USERDOMAIN\$env:USERNAME"
    "Administrador.: $admin"
    "Periodo.......: $dtIni a $dtFim"
) | Out-File (Join-Path $dest '00-resumo.txt') -Encoding utf8

# ------------------------------------------------- 2. config e log TopDesk
Secao "Configuracao e logs do TopDesk"
$raizes = @()
$raizes += Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName 'AppData\Roaming' }
$raizes += 'C:\Windows\System32\config\systemprofile\AppData\Roaming'
$raizes += 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming'
$raizes += 'C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming'

$destApp = Join-Path $dest '01-topdesk'
New-Item -ItemType Directory -Path $destApp -Force | Out-Null
foreach ($r in $raizes) {
    foreach ($app in @('DelexOne', 'Shisha', 'Pedesk', 'TopDesk', 'RustDesk')) {
        $origem = Join-Path $r $app
        if (-not (Test-Path $origem -ErrorAction SilentlyContinue)) { continue }
        $rotulo = ($origem -replace '[:\\]', '_')
        $alvo = Join-Path $destApp $rotulo
        New-Item -ItemType Directory -Path $alvo -Force | Out-Null
        Copy-Item (Join-Path $origem '*') $alvo -Recurse -Force `
            -ErrorAction SilentlyContinue -ErrorVariable +erros 2>$null
        $n = (Get-ChildItem $alvo -Recurse -File -ErrorAction SilentlyContinue).Count
        Write-Host ("    {0}: {1} arquivo(s)" -f $origem, $n)
    }
}

# servico e processos do TopDesk
Get-Service | Where-Object { $_.Name -match 'delexone|shisha|pedesk|topdesk|rustdesk' } |
    Select-Object Name, DisplayName, Status, StartType |
    Format-List | Out-String | Out-File (Join-Path $dest '01-servico.txt') -Encoding utf8

Get-CimInstance Win32_Process |
    Where-Object { $_.Name -match 'delexone|shisha|pedesk|topdesk|rustdesk' } |
    Select-Object ProcessId, Name, CreationDate, CommandLine |
    Format-List | Out-String -Width 500 |
    Out-File (Join-Path $dest '01-processos.txt') -Encoding utf8

# ------------------------------------------------------------ 3. seguranca
if ($admin) {
    Secao "Log de Seguranca"
    # 4624 logon / 4625 falha / 4634 logoff / 4647 logoff iniciado pelo usuario
    Eventos 'Security' @(4624, 4625, 4634, 4647) '02-logons.txt' 'logons'
    # 4800 tela bloqueada / 4801 desbloqueada - mostra interacao humana
    Eventos 'Security' @(4800, 4801, 4802, 4803) '03-bloqueio-tela.txt' 'bloqueio de tela'
    # contas e grupos
    Eventos 'Security' @(4720, 4722, 4724, 4726, 4728, 4732, 4738, 4756) `
        '04-contas.txt' 'alteracoes de conta'
    # criacao de processo (so se a auditoria estiver ligada)
    Eventos 'Security' @(4688) '05-processos-criados.txt' 'criacao de processo'
} else {
    "(pulado: exige Administrador)" |
        Out-File (Join-Path $dest '02-logons.txt') -Encoding utf8
}

# --------------------------------------------------------------- 4. sistema
Secao "Log do Sistema"
# 7045 servico instalado / 7034-7036 estado de servico / 6005-6006 boot e shutdown
Eventos 'System' @(7045, 7030, 7040, 6005, 6006, 6008, 1074) '06-sistema.txt' 'sistema'

Secao "Sessoes RDP"
Eventos 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' `
    @(21, 22, 23, 24, 25, 39, 40) '07-rdp-sessoes.txt' 'RDP sessoes'
Eventos 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' `
    @(1149) '08-rdp-conexoes.txt' 'RDP conexoes'

Secao "Defender"
Eventos 'Microsoft-Windows-Windows Defender/Operational' `
    @(1116, 1117, 1006, 1007, 5001, 5007) '09-defender.txt' 'Defender'

Secao "PowerShell"
Eventos 'Microsoft-Windows-PowerShell/Operational' @(4104) '10-powershell.txt' 'PowerShell'

Secao "Tarefas agendadas"
Eventos 'Microsoft-Windows-TaskScheduler/Operational' @(106, 140, 141) `
    '11-tarefas-eventos.txt' 'tarefas agendadas'

# ------------------------------------------------------- 5. estado da maquina
Secao "Contas locais e administradores"
$contas = Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" |
    Select-Object Name, Disabled, Lockout, PasswordRequired, SID
Salvar $contas '12-contas-locais.txt'

try {
    $grupo = (Get-CimInstance Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'").Name
    $membros = Get-CimInstance Win32_GroupUser -Filter "GroupComponent=`"Win32_Group.Domain='$env:COMPUTERNAME',Name='$grupo'`"" |
        ForEach-Object { ([wmi]$_.PartComponent).Caption }
    $membros | Out-File (Join-Path $dest '13-administradores.txt') -Encoding utf8
} catch {
    "(nao foi possivel listar o grupo de administradores: $($_.Exception.Message))" |
        Out-File (Join-Path $dest '13-administradores.txt') -Encoding utf8
}

Secao "Outros programas de acesso remoto"
$remotos = 'anydesk|teamviewer|ammyy|supremo|ultraviewer|screenconnect|connectwise|' +
           'splashtop|logmein|gotoassist|atera|dameware|radmin|vnc|chrome remote|' +
           'quickassist|mesh|tacticalrmm|action1|ngrok'
$chaves = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$instalado = Get-ItemProperty $chaves -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName } |
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation
Salvar ($instalado | Where-Object { $_.DisplayName -match $remotos }) '14-acesso-remoto.txt'
Salvar ($instalado | Sort-Object InstallDate -Descending) '15-programas-instalados.txt'

Secao "Tarefas agendadas existentes"
$tarefas = Get-ScheduledTask -ErrorAction SilentlyContinue |
    ForEach-Object {
        $i = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        [pscustomobject]@{
            Nome      = $_.TaskName
            Caminho   = $_.TaskPath
            Estado    = $_.State
            Autor     = $_.Author
            Usuario   = $_.Principal.UserId
            UltimaExec= $i.LastRunTime
            Acao      = ($_.Actions | ForEach-Object { $_.Execute }) -join '; '
        }
    }
Salvar ($tarefas | Sort-Object UltimaExec -Descending) '16-tarefas-agendadas.txt'

Secao "Execucao recente (Prefetch)"
$pf = Get-ChildItem 'C:\Windows\Prefetch\*.pf' -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -ge $dtIni -and $_.LastWriteTime -le $dtFim } |
    Select-Object LastWriteTime, Name | Sort-Object LastWriteTime
Salvar $pf '17-prefetch.txt'

Secao "Chaves de inicializacao automatica"
$run = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
)
($run | ForEach-Object {
    if (Test-Path $_) { "--- $_"; (Get-ItemProperty $_) | Format-List | Out-String }
}) | Out-File (Join-Path $dest '18-autorun.txt') -Encoding utf8

Secao "Arquivos mexidos no periodo"
$alvos = @()
Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    foreach ($sub in @('Desktop', 'Downloads', 'Documents')) {
        $p = Join-Path $_.FullName $sub
        if (Test-Path $p -ErrorAction SilentlyContinue) { $alvos += $p }
    }
}
$arquivos = foreach ($a in $alvos) {
    Get-ChildItem $a -Recurse -File -Depth 3 -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $dtIni -and $_.LastWriteTime -le $dtFim } |
        Select-Object LastWriteTime, CreationTime, Length, FullName
}
Salvar ($arquivos | Sort-Object LastWriteTime) '19-arquivos-periodo.txt'

Secao "Rede"
Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort,
        @{n='Processo'; e={ (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name }} |
    Format-Table -AutoSize | Out-String -Width 300 |
    Out-File (Join-Path $dest '20-conexoes-agora.txt') -Encoding utf8

# ------------------------------------------------------------------ fechar
if ($erros.Count) {
    $erros | ForEach-Object { $_.ToString() } |
        Out-File (Join-Path $dest '99-erros.txt') -Encoding utf8
    Write-Host ("    {0} caminho(s) sem acesso - ver 99-erros.txt" -f $erros.Count) `
        -ForegroundColor DarkYellow
}

Secao "Compactando"
$zip = Join-Path $Saida ("{0}-{1}.zip" -f $env:COMPUTERNAME, $carimbo)
Compress-Archive -Path (Join-Path $dest '*') -DestinationPath $zip -Force

Write-Host ""
Write-Host "Coleta concluida." -ForegroundColor Green
Write-Host ("Pasta : {0}" -f $dest)
Write-Host ("Pacote: {0}" -f $zip)
Write-Host ""
Write-Host "Leia primeiro: 03-bloqueio-tela.txt, 02-logons.txt, 06-sistema.txt" -ForegroundColor Yellow

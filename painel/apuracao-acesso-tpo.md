# Apuração de acesso remoto — máquina `tpo` (ID 148796291)

Incidente relatado: conexão externa longa e não autorizada, última visto em
**segunda-feira, 09/11/2026 18:03:32**. Hoje é 13/11/2026, então os registros
ainda existem (retenção do painel = 90 dias, `RETENCAO_DIAS` em
`topdesk-painel.py:95`).

## Onde está a prova

O cliente TopDesk envia três eventos por conexão para `POST /api/audit/conn`
(`topdesk-painel.py:13`), e o painel grava na tabela `sessao`:

| coluna | o que é |
|---|---|
| `alvo_id` | máquina acessada (aqui, `148796291`) |
| `peer_id` / `peer_nome` | **quem acessou** — ID e nome do cliente de origem |
| `ip` | IP de origem da conexão |
| `tipo` | `remote`, `file_transfer`, `port_forward`, `view_camera`, `terminal` |
| `inicio` / `fim` | em UTC ISO — a duração sai da diferença |
| `encerrada_por` | `cliente`, `painel`, ou vazio |

O banco fica no volume `painel-dados`, em `/dados/painel.db` dentro do
container `topdesk-painel`.

> Ressalva honesta: `/api/audit` não exige token (é o cliente que posta, sem
> autenticação). Serve como trilha operacional sólida, mas não é prova
> forense inviolável — quem alcança a porta 21114 pode injetar evento falso.

## 1. Sessões da máquina tpo (o principal)

Rodar **no servidor do painel**:

```bash
docker exec -i topdesk-painel python3 - <<'PY'
import sqlite3
from datetime import datetime, timedelta
BR = timedelta(hours=-3)
def br(s):
    if not s: return "          (em aberto)"
    return (datetime.fromisoformat(s) + BR).strftime("%d/%m/%Y %H:%M:%S")
c = sqlite3.connect("/dados/painel.db"); c.row_factory = sqlite3.Row
q = """SELECT * FROM sessao WHERE alvo_id='148796291' ORDER BY inicio DESC LIMIT 50"""
for r in c.execute(q):
    ini = datetime.fromisoformat(r["inicio"])
    fim = datetime.fromisoformat(r["fim"]) if r["fim"] else None
    dur = str(fim - ini).split(".")[0] if fim else "EM ABERTO"
    print(f'{br(r["inicio"])} -> {br(r["fim"]):>21}  dur={dur:>10}  '
          f'de={r["peer_id"]}/{r["peer_nome"]}  tipo={r["tipo"]}  '
          f'ip={r["ip"]}  fechou={r["encerrada_por"]}  conn={r["conn_id"]}')
PY
```

## 2. O mesmo peer tocou outras máquinas?

Troque `<PEER_ID>` pelo que aparecer na coluna `de=` acima:

```bash
docker exec -i topdesk-painel python3 -c "import sqlite3;c=sqlite3.connect('/dados/painel.db');[print(r) for r in c.execute(\"SELECT inicio,fim,alvo_id,tipo,ip FROM sessao WHERE peer_id='<PEER_ID>' ORDER BY inicio DESC LIMIT 100\")]"
```

## 3. Houve transferência de arquivo?

O painel conta eventos `file` (`topdesk-painel.py:539`). O corpo bruto tem os
detalhes:

```bash
docker exec -i topdesk-painel python3 -c "import sqlite3;c=sqlite3.connect('/dados/painel.db');[print(r) for r in c.execute(\"SELECT quando,tipo,corpo FROM evento WHERE quando >= '2026-11-09' AND quando < '2026-11-11' ORDER BY quando\")]"
```

Qualquer linha com `tipo='file'`, ou sessão com `tipo=file_transfer` no passo 1,
significa cópia de arquivo — muda a gravidade do caso.

## 4. Confirmar o estado atual da máquina

No print ela já aparece `bloqueada` / `sem autorizacao`, com RECEBE e INICIA
desligados. Isso usa `approve-mode=click` + disconnect contínuo
(`topdesk-painel.py:25`), empurrado por heartbeat. Como ela está **offline**
desde 09/11, o bloqueio só passa a valer de fato quando ela voltar a aparecer e
receber heartbeat.

## 5. Coleta dentro do Windows da tpo

`coletar-evidencias.ps1` (nesta pasta) roda **na máquina investigada**, como
Administrador. Só lê e copia — não altera nada — e fecha num .zip:

```powershell
.\coletar-evidencias.ps1 -Inicio '2026-11-09' -Fim '2026-11-11'
```

Cobre o que o painel não enxerga: logons e falhas (4624/4625), bloqueio e
desbloqueio de tela (4800/4801 — mostra se havia gente interagindo durante a
sessão), serviços criados (7045), contas e grupos alterados, Defender,
PowerShell (4104), tarefas agendadas, Prefetch, autorun, programas instalados
por data, arquivos mexidos no período, e a config/logs do TopDesk de todos os
perfis (`%APPDATA%\TopDesk`, incluindo o perfil do serviço).

Ler nesta ordem: `03-bloqueio-tela.txt`, `02-logons.txt`, `06-sistema.txt`,
`14-acesso-remoto.txt`, `19-arquivos-periodo.txt`.

## Contenção — na ordem

1. **Manter bloqueada** no painel até a apuração fechar (já está).
2. **Quando a máquina voltar**, confirmar que recebeu o bloqueio: ela precisa
   estar `online` e com último contato recente.
3. Na máquina, trocar a senha de acesso não supervisionado do TopDesk e revisar
   `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\RustDesk2.toml`
   (whitelist e permissões).
4. Conferir no Windows da `tpo` o que foi feito na sessão: Visualizador de
   Eventos → logons, criação de contas, serviços novos (ID 7045), e o histórico
   do usuário `thiagoppinto`.
5. Se o passo 3 mostrar transferência de arquivo, tratar como vazamento de
   dados, não só como acesso indevido.

## Lacunas que valem fechar depois

- `/api/audit` sem token: dá para forjar evento. Fechar exigiria filtrar a 21114
  por origem no proxy.
- A tela de Histórico mostra só as 100 últimas sessões fechadas
  (`topdesk-painel.py:519`), sem filtro por máquina — por isso a consulta direta
  ao banco acima.

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Painel TopDesk - ver quem esta conectado a quem, derrubar sessoes e suspender
maquinas. Sem RustDesk Server Pro.

COMO FUNCIONA
    O cliente TopDesk/RustDesk fala com um "api-server" por HTTP. Quando a opcao
    api-server esta vazia, ele deriva o endereco do servidor de rendezvous na
    porta 21116-2 = 21114 (src/common.rs, get_api_server_). Suas maquinas ja
    postam para http://<seu-servidor>:21114 sem configuracao extra.

    OBSERVACAO  - POST /api/audit/conn, tres eventos por conexao:
        1. {"action":"new",  "ip":..., "id":<maquina acessada>, "conn_id":N}
        2. {"peer":[<id de quem acessa>,<nome>], "type":"remote", "conn_id":N}
        3. {"action":"close", "conn_id":N}

    CONTROLE    - POST /api/heartbeat, a cada ~3s durante sessao ativa e ~15s em
    repouso. O cliente ENVIA {"id","uuid","ver","conns":[conn_id],"modified_at"}
    e OBEDECE a resposta (src/hbbs_http/sync.rs):
        {"disconnect":[conn_id,...]}  -> derruba essas sessoes
           (src/server/connection.rs:975 fecha com "Closed manually by web console")
        {"strategy":{"config_options":{...}}, "modified_at":<ts>}
           -> aplica configuracao no cliente (handle_config_options)

POR QUE O BLOQUEIO USA approve-mode E NAO stop-service
    stop-service=Y funciona, mas em sync.rs:103 o cliente PARA de enviar
    heartbeat quando essa opcao esta ligada. A maquina ficaria muda e sem
    desbloqueio remoto possivel. approve-mode=click exige aprovacao local em
    toda conexao (connection.rs:2676) e mantem o heartbeat vivo - reversivel.
    Somado ao disconnect continuo, nenhuma sessao se sustenta.

REQUISITOS
    Python 3.7+. Somente biblioteca padrao.

USO
    export PAINEL_TOKEN=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32)
    python3 topdesk-painel.py
    Painel: http://<servidor>:21114/?token=<o mesmo token>

    Use apenas letras e numeros no token. Em query string o caractere "+" e
    lido como espaco e o "/" quebra o caminho, entao base64 cru nao serve.

VARIAVEIS
    PAINEL_TOKEN (obrigatoria) | PAINEL_PORTA (21114) | PAINEL_BIND (0.0.0.0)
    PAINEL_DB (./topdesk-painel.db)

SEGURANCA
    /api/audit/* e /api/heartbeat precisam ficar abertos - e o cliente que
    chama, sem credencial. O painel e as acoes de controle exigem o token.
    Como o canal e HTTP puro, quem estiver no meio do caminho pode injetar
    configuracao nos clientes. Publique atras de HTTPS quando puder.
"""

import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import autorizacao as autz

TOKEN = os.environ.get("PAINEL_TOKEN", "")
# Token restrito, so para /api/painel/ad-sync. Serve para deixar o exportador
# agendado em servidor de cliente sem expor o token principal, que suspende
# maquinas, emite licenca e troca o modo de operacao.
TOKEN_SYNC = os.environ.get("PAINEL_TOKEN_SYNC", "")
PORTA = int(os.environ.get("PAINEL_PORTA", "21114"))
BIND = os.environ.get("PAINEL_BIND", "0.0.0.0")
DB = os.environ.get("PAINEL_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "topdesk-painel.db"))

MAX_BODY = 256 * 1024
RETENCAO_DIAS = 90
ONLINE_SEG = 60          # sem heartbeat por mais que isso = offline

# Limitador de tentativas da pagina publica de ativacao, por IP.
_tentativas = {}
_tent_lock = threading.Lock()
MAX_TENTATIVAS = 10          # por janela
JANELA_SEG = 60


def pode_tentar(ip):
    agora_s = time.time()
    with _tent_lock:
        fila = [t for t in _tentativas.get(ip, []) if agora_s - t < JANELA_SEG]
        if len(fila) >= MAX_TENTATIVAS:
            _tentativas[ip] = fila
            return False
        fila.append(agora_s)
        _tentativas[ip] = fila
        if len(_tentativas) > 5000:      # nao deixa crescer sem limite
            for k in [k for k, v in _tentativas.items()
                      if not any(agora_s - t < JANELA_SEG for t in v)]:
                _tentativas.pop(k, None)
        return True


_lock = threading.Lock()
_con = sqlite3.connect(DB, check_same_thread=False)
_con.row_factory = sqlite3.Row


def agora():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_db():
    with _lock:
        _con.executescript("""
        CREATE TABLE IF NOT EXISTS sessao (
            pk INTEGER PRIMARY KEY AUTOINCREMENT,
            alvo_id TEXT NOT NULL, conn_id INTEGER, session_id TEXT,
            peer_id TEXT, peer_nome TEXT, tipo TEXT, ip TEXT,
            inicio TEXT NOT NULL, autenticou TEXT, fim TEXT, encerrada_por TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_aberta ON sessao(alvo_id, conn_id, fim);

        CREATE TABLE IF NOT EXISTS dispositivo (
            id TEXT PRIMARY KEY,
            visto_em TEXT, versao TEXT, conns TEXT DEFAULT '[]',
            bloqueado INTEGER DEFAULT 0,
            strategy_ts INTEGER DEFAULT 0,
            matar TEXT DEFAULT '[]',
            hostname TEXT, usuario TEXT, so TEXT, cpu TEXT, memoria TEXT, sysinfo_em TEXT
        );

        CREATE TABLE IF NOT EXISTS evento (
            pk INTEGER PRIMARY KEY AUTOINCREMENT,
            quando TEXT NOT NULL, tipo TEXT NOT NULL, corpo TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_ev ON evento(quando);
        """)
        # migracao suave de bancos criados pela v1
        cols = {r["name"] for r in _con.execute("PRAGMA table_info(sessao)")}
        if "encerrada_por" not in cols:
            _con.execute("ALTER TABLE sessao ADD COLUMN encerrada_por TEXT")
        dcols = {r["name"] for r in _con.execute("PRAGMA table_info(dispositivo)")}
        for c in ("hostname", "usuario", "so", "cpu", "memoria", "sysinfo_em"):
            if c not in dcols:
                _con.execute(f"ALTER TABLE dispositivo ADD COLUMN {c} TEXT")
        _con.commit()
        autz.init_schema(_con)


def limpar_antigos():
    corte = datetime.fromtimestamp(time.time() - RETENCAO_DIAS * 86400,
                                   timezone.utc).isoformat(timespec="seconds")
    with _lock:
        _con.execute("DELETE FROM sessao WHERE fim IS NOT NULL AND fim < ?", (corte,))
        _con.execute("DELETE FROM evento WHERE quando < ?", (corte,))
        _con.commit()


def texto(v):
    if v is None:
        return None
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


def _ints(seq):
    out = []
    for x in seq or []:
        try:
            out.append(int(x))
        except (TypeError, ValueError):
            pass
    return out


# --------------------------------------------------------------- auditoria
def registrar_conn(d):
    alvo = texto(d.get("id")) or "?"
    conn_id = d.get("conn_id")
    sess = texto(d.get("session_id"))
    acao = d.get("action")

    with _lock:
        aberta = _con.execute(
            "SELECT pk FROM sessao WHERE alvo_id=? AND conn_id IS ? AND fim IS NULL"
            " ORDER BY pk DESC LIMIT 1", (alvo, conn_id)).fetchone()

        if acao == "new":
            _con.execute("INSERT INTO sessao (alvo_id, conn_id, session_id, ip, inicio)"
                         " VALUES (?,?,?,?,?)",
                         (alvo, conn_id, sess, texto(d.get("ip")), agora()))
        elif acao == "close":
            if aberta:
                _con.execute("UPDATE sessao SET fim=? WHERE pk=?", (agora(), aberta["pk"]))
        elif "peer" in d:
            peer = d.get("peer")
            if isinstance(peer, (list, tuple)) and len(peer) >= 2:
                pid, pnome = texto(peer[0]), texto(peer[1])
            else:
                pid, pnome = texto(peer), None
            tipo = d.get("type")
            if isinstance(tipo, int):
                tipo = {0: "remote", 1: "file_transfer", 2: "port_forward",
                        3: "view_camera", 4: "terminal"}.get(tipo, str(tipo))
            if aberta:
                _con.execute("UPDATE sessao SET peer_id=?, peer_nome=?, tipo=?, autenticou=?,"
                             " session_id=COALESCE(session_id,?) WHERE pk=?",
                             (pid, pnome, texto(tipo), agora(), sess, aberta["pk"]))
            else:
                _con.execute("INSERT INTO sessao (alvo_id, conn_id, session_id, peer_id,"
                             " peer_nome, tipo, inicio, autenticou) VALUES (?,?,?,?,?,?,?,?)",
                             (alvo, conn_id, sess, pid, pnome, texto(tipo), agora(), agora()))
        _con.commit()


def registrar_sysinfo(d):
    """O cliente posta hostname/username/os/cpu/memoria em /api/sysinfo
    (crate::get_sysinfo em src/common.rs). E daqui que sai o nome da maquina."""
    dev = texto(d.get("id"))
    if not dev:
        return
    with _lock:
        _con.execute("INSERT OR IGNORE INTO dispositivo (id) VALUES (?)", (dev,))
        _con.execute("UPDATE dispositivo SET hostname=?, usuario=?, so=?, cpu=?,"
                     " memoria=?, sysinfo_em=?, versao=COALESCE(?,versao) WHERE id=?",
                     (texto(d.get("hostname")), texto(d.get("username")), texto(d.get("os")),
                      texto(d.get("cpu")), texto(d.get("memory")), agora(),
                      texto(d.get("version")), dev))
        _con.commit()


def guardar_evento(tipo, d):
    with _lock:
        _con.execute("INSERT INTO evento (quando, tipo, corpo) VALUES (?,?,?)",
                     (agora(), tipo, json.dumps(d, ensure_ascii=False)[:MAX_BODY]))
        _con.commit()


# --------------------------------------------------------------- controle
def opcoes_da_estrategia(bloqueado):
    """Config empurrada ao cliente. Valor vazio faz o cliente REMOVER a opcao
    e voltar ao padrao (handle_config_options em sync.rs)."""
    return {"approve-mode": "click" if bloqueado else ""}


def heartbeat(d):
    """Processa o heartbeat e devolve o que o cliente deve obedecer."""
    dev = texto(d.get("id")) or "?"
    conns_bruto = d.get("conns")
    conns = _ints(conns_bruto)
    tem_lista_conns = isinstance(conns_bruto, (list, tuple))
    try:
        cli_ts = int(d.get("modified_at") or 0)
    except (TypeError, ValueError):
        cli_ts = 0

    resp = {}
    with _lock:
        _con.execute("INSERT OR IGNORE INTO dispositivo (id) VALUES (?)", (dev,))
        _con.execute("UPDATE dispositivo SET visto_em=?, versao=?, conns=? WHERE id=?",
                     (agora(), texto(d.get("ver")), json.dumps(conns), dev))

        # Saneia sessoes "presas": se o cliente informa a lista de conexoes ativas,
        # qualquer sessao aberta ausente dessa lista e encerrada no painel.
        if tem_lista_conns:
            ts_fim = agora()
            if conns:
                marcas = ",".join("?" * len(conns))
                _con.execute(
                    "UPDATE sessao SET fim=?, encerrada_por=COALESCE(encerrada_por,'cliente')"
                    f" WHERE alvo_id=? AND fim IS NULL AND conn_id IS NOT NULL AND conn_id NOT IN ({marcas})",
                    [ts_fim, dev] + conns,
                )
            else:
                _con.execute(
                    "UPDATE sessao SET fim=?, encerrada_por=COALESCE(encerrada_por,'cliente')"
                    " WHERE alvo_id=? AND fim IS NULL AND conn_id IS NOT NULL",
                    (ts_fim, dev),
                )

        r = _con.execute("SELECT * FROM dispositivo WHERE id=?", (dev,)).fetchone()

        bloqueado, motivo = autz.deve_bloquear(_con, r)
        # Se o estado efetivo mudou (licenca venceu, foi emitida, modo trocado),
        # bumpa o strategy_ts para o cliente receber a configuracao nova.
        if int(r["bloq_efetivo"] or 0) != int(bloqueado):
            _con.execute("UPDATE dispositivo SET bloq_efetivo=?, strategy_ts=? WHERE id=?",
                         (1 if bloqueado else 0, int(time.time()), dev))
            r = _con.execute("SELECT * FROM dispositivo WHERE id=?", (dev,)).fetchone()
        fila = _le_fila(r["matar"])

        # Sessoes a derrubar:
        #   a) as marcadas pelo botao Derrubar (validade curta)
        #   b) todas, se esta maquina nao pode RECEBER acesso
        #   c) as cujo lado de origem esta proibido de INICIAR - avaliado agora,
        #      nao por fila, para que liberar tenha efeito imediato
        alvos = {c for c, _ in fila}
        if bloqueado:
            alvos |= set(conns)
        if conns:
            marcas = ",".join("?" * len(conns))
            for row in _con.execute(
                    "SELECT s.conn_id FROM sessao s JOIN dispositivo d ON d.id = s.peer_id"
                    f" WHERE s.alvo_id=? AND s.fim IS NULL AND s.conn_id IN ({marcas})"
                    " AND COALESCE(d.bloq_saida,0)=1", [dev] + conns):
                alvos.add(int(row["conn_id"]))
        if alvos:
            resp["disconnect"] = sorted(alvos)
            # marca no historico quem foi derrubado pelo painel
            for c in alvos:
                _con.execute("UPDATE sessao SET encerrada_por='painel'"
                             " WHERE alvo_id=? AND conn_id=? AND fim IS NULL", (dev, c))
            if fila:
                _con.execute("UPDATE dispositivo SET matar='[]' WHERE id=?", (dev,))

        # Autorizacao: o cliente novo obedece; o antigo simplesmente ignora.
        resp["authz"] = autz.autorizacao(_con, r)

        # Estrategia: so quando o cliente ainda nao aplicou a versao atual.
        srv_ts = int(r["strategy_ts"] or 0)
        if srv_ts != cli_ts:
            resp["strategy"] = {"config_options": opcoes_da_estrategia(bloqueado)}
            resp["modified_at"] = srv_ts

        _con.commit()
    return resp


def killar_saidas_de(peer_id):
    """Enfileira o corte das sessoes em que 'peer_id' e quem acessa. O comando
    vai para a maquina de DESTINO, que e quem obedece ao disconnect."""
    with _lock:
        abertas = _con.execute(
            "SELECT alvo_id, conn_id FROM sessao WHERE peer_id=? AND fim IS NULL"
            " AND conn_id IS NOT NULL", (peer_id,)).fetchall()
    for r in abertas:
        marcar_kill(r["alvo_id"], r["conn_id"])
    return len(abertas)


VALIDADE_KILL = 300      # segundos: um corte enfileirado expira depois disso


def _le_fila(bruto):
    """Aceita o formato antigo (lista de int) e o novo (lista de [conn, ts]).
    Descarta o que passou da validade - senao um conn_id antigo derrubaria uma
    conexao futura que reutilizasse o mesmo numero."""
    agora_s = time.time()
    saida = []
    try:
        for it in json.loads(bruto or "[]"):
            if isinstance(it, (list, tuple)) and len(it) == 2:
                c, t = int(it[0]), float(it[1])
            else:
                c, t = int(it), agora_s          # formato antigo: assume agora
            if agora_s - t <= VALIDADE_KILL:
                saida.append([c, t])
    except Exception:
        return []
    return saida


def marcar_kill(dev, conn_id):
    with _lock:
        _con.execute("INSERT OR IGNORE INTO dispositivo (id) VALUES (?)", (dev,))
        r = _con.execute("SELECT matar FROM dispositivo WHERE id=?", (dev,)).fetchone()
        fila = [x for x in _le_fila(r["matar"]) if x[0] != int(conn_id)]
        fila.append([int(conn_id), time.time()])
        _con.execute("UPDATE dispositivo SET matar=? WHERE id=?",
                     (json.dumps(fila), dev))
        _con.commit()


def definir_bloqueio(dev, bloquear):
    with _lock:
        _con.execute("INSERT OR IGNORE INTO dispositivo (id) VALUES (?)", (dev,))
        _con.execute("UPDATE dispositivo SET bloqueado=?, strategy_ts=? WHERE id=?",
                     (1 if bloquear else 0, int(time.time()), dev))
        _con.commit()


# --------------------------------------------------------------- consulta
def consultar():
    limite = datetime.fromtimestamp(time.time() - ONLINE_SEG,
                                    timezone.utc).isoformat(timespec="seconds")
    with _lock:
        ativas = [dict(r) for r in _con.execute(
            "SELECT s.* FROM sessao s JOIN dispositivo d ON d.id = s.alvo_id"
            " WHERE s.fim IS NULL AND d.visto_em >= ? ORDER BY s.inicio DESC LIMIT 200",
            (limite,))]
        hist = [dict(r) for r in _con.execute(
            "SELECT * FROM sessao WHERE fim IS NOT NULL ORDER BY fim DESC LIMIT 100")]
        disp = []
        for r in _con.execute(
                "SELECT * FROM dispositivo ORDER BY"
                " CASE WHEN hostname IS NULL OR hostname='' THEN 1 ELSE 0 END,"
                " LOWER(hostname), id"):
            x = dict(r)
            x["online"] = bool(x["visto_em"] and x["visto_em"] >= limite)
            est, det = autz.estado(_con, r)
            x["autz"], x["autz_detalhe"] = est, det
            x["autorizada"] = autz.autorizada(est)
            blo, mot = autz.deve_bloquear(_con, r)
            x["bloq_efetivo"], x["bloq_motivo"] = blo, mot
            x["bloq_saida"] = bool(x.get("bloq_saida"))
            x["authz"] = autz.autorizacao(_con, r)
            try:
                x["conns"] = json.loads(x["conns"] or "[]")
            except Exception:
                x["conns"] = []
            disp.append(x)
        arq = _con.execute("SELECT COUNT(*) c FROM evento WHERE tipo='file'").fetchone()["c"]

    # id -> rotulo legivel, para traduzir os IDs numericos das sessoes
    nomes = {}
    bloqueadas = {x["id"]: x["bloq_efetivo"] for x in disp}
    for x in disp:
        if x.get("hostname"):
            nomes[x["id"]] = {"hostname": x["hostname"], "usuario": x.get("usuario")}
    for lista in (ativas, hist):
        for s_ in lista:
            a = nomes.get(s_.get("alvo_id"))
            if a:
                s_["alvo_hostname"], s_["alvo_usuario"] = a["hostname"], a["usuario"]
            p = nomes.get(s_.get("peer_id"))
            if p:
                s_["peer_hostname"], s_["peer_usuario"] = p["hostname"], p["usuario"]
            s_["peer_bloqueada"] = bool(bloqueadas.get(s_.get("peer_id")))

    with _lock:
        modo = autz.cfg_get(_con, "modo", "observando")
        ad = autz.resumo_ad(_con)
        tokens = autz.listar_tokens(_con)
    return {"ativas": ativas, "historico": hist, "dispositivos": disp,
            "eventos_arquivo": arq, "modo": modo, "ad": ad, "tokens": tokens,
            "prazos": list(autz.PRAZOS_VALIDOS), "agora": agora()}


PAGINA = """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Painel TopDesk</title><style>
:root{--bg:#fff;--fg:#1a1a1a;--mut:#6b7280;--bd:#e5e7eb;--card:#f9fafb;--ok:#388a31;--warn:#b45309;--dang:#b91c1c}
@media(prefers-color-scheme:dark){:root{--bg:#15171a;--fg:#e8e8e8;--mut:#9aa0a6;--bd:#2c2f34;--card:#1c1f23;--ok:#45aa3d;--warn:#f59e0b;--dang:#ef4444}}
*{box-sizing:border-box}body{margin:0;padding:24px;background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:28px 0 10px;font-weight:600}
.sub{color:var(--mut);font-size:13px}
.wrap{overflow-x:auto;border:1px solid var(--bd);border-radius:8px;background:var(--card)}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th{text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);
padding:10px 12px;border-bottom:1px solid var(--bd);white-space:nowrap}
td{padding:9px 12px;border-bottom:1px solid var(--bd);white-space:nowrap}
tr:last-child td{border-bottom:0}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:7px}
.viva{background:var(--ok)}.espera{background:var(--warn)}.off{background:var(--mut)}.blk{background:var(--dang)}
.vazio{padding:20px 12px;color:var(--mut)}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.big{font-size:16px;font-weight:600}
button{font:inherit;padding:5px 11px;border-radius:6px;border:1px solid var(--bd);
background:transparent;color:var(--fg);cursor:pointer}
button:hover{border-color:var(--mut)}
button.perigo{color:var(--dang);border-color:var(--dang)}
button.liberar{color:var(--ok);border-color:var(--ok)}
.tag{font-size:11px;padding:2px 7px;border-radius:99px;border:1px solid var(--dang);color:var(--dang)}
.pill{font-size:11px;padding:2px 8px;border-radius:99px;border:1px solid var(--bd);color:var(--mut)}
.pill.ok{border-color:var(--ok);color:var(--ok)}
.pill.avisa{border-color:var(--warn);color:var(--warn)}
.pill.ruim{border-color:var(--dang);color:var(--dang)}
.faixa{margin:12px 0 4px;padding:10px 14px;border-radius:8px;border:1px solid var(--bd);background:var(--card)}
.faixa.alerta{border-color:var(--warn)}
select{font:inherit;padding:4px 8px;border-radius:6px;border:1px solid var(--bd);background:var(--card);color:var(--fg)}
#filtro{margin:8px 0;padding:8px 12px;width:100%;max-width:360px;border-radius:6px;
border:1px solid var(--bd);background:var(--card);color:var(--fg);font:inherit}
</style></head><body>
<h1>Painel TopDesk</h1>
<div class="sub" id="rodape">carregando...</div>
<div id="faixaModo" class="faixa"></div>

<h2>Conectados agora</h2><div class="wrap"><table>
<thead><tr><th>Estado</th><th>Quem acessa (origem)</th><th>Maquina acessada (destino)</th><th>Tipo</th><th>IP de origem</th><th>Desde</th><th></th></tr></thead>
<tbody id="ativas"></tbody></table></div>

<h2>Maquinas <span class="sub" id="contaMaq"></span></h2>
<div class="sub"><b>Recebe</b> controla conexoes que chegam na maquina. <b>Inicia</b> controla conexoes que ela abre para outras - bloquear corta na hora as sessoes em que ela e a origem. A coluna Autorizacao mostra a licenca; ela informa e vence, mas quem bloqueia e voce. Tudo reversivel.</div>
<input id="filtro" type="search" placeholder="Filtrar por maquina, usuario ou ID..." autocomplete="off">
<div class="wrap" style="margin-top:8px"><table>
<thead><tr><th>Estado</th><th>Maquina</th><th>Usuario logado</th><th>Autorizacao</th><th>Recebe</th><th>Inicia</th><th>ID</th><th>Ultimo contato</th><th></th></tr></thead>
<tbody id="disp"></tbody></table></div>

<h2>Tokens de ativacao <span class="sub" id="contaTk"></span></h2>
<div class="sub">Gere um codigo, entregue a pessoa e ela ativa sozinha em <b><span id="urlAtivar"></span></b>. Cada codigo vale para uma maquina e some depois de usado.</div>
<div style="margin:10px 0"><button onclick="novoToken()">Gerar codigo</button></div>
<div class="wrap"><table>
<thead><tr><th>Codigo</th><th>Vale por</th><th>Anotacao</th><th>Situacao</th><th>Criado</th><th></th></tr></thead>
<tbody id="tokens"></tbody></table></div>

<h2>Encerradas recentemente</h2><div class="wrap"><table>
<thead><tr><th>Quem acessou (origem)</th><th>Maquina acessada (destino)</th><th>Tipo</th><th>IP</th><th>Inicio</th><th>Fim</th><th>Duracao</th><th>Encerrada por</th></tr></thead>
<tbody id="hist"></tbody></table></div>

<script>
const tok = new URLSearchParams(location.search).get('token') || '';
const esc = s => (s??'').toString().replace(/[<>&"]/g, c => ({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[c]));
const hora = s => s ? new Date(s).toLocaleString('pt-BR') : '--';
function dur(a,b){ if(!a) return '--'; const ms=(b?new Date(b):new Date())-new Date(a);
  if(ms<0) return '--'; const s=Math.floor(ms/1000); const h=Math.floor(s/3600), m=Math.floor(s%3600/60);
  return h ? h+'h '+m+'min' : (m ? m+'min' : s+'s'); }
function ver(v){
  if(v==null||v==='') return '--';
  const s=String(v);
  if(s.includes('.')) return s;               // ja veio legivel do sysinfo
  const n=parseInt(s,10); if(!n||isNaN(n)) return s;
  // hbb_common/src/lib.rs:270 -> maior*1000000 + menor*1000 + correcao*10
  const p10=n%1000, sub=p10%10;
  return Math.floor(n/1000000)+'.'+Math.floor(n/1000)%1000+'.'+Math.floor(p10/10)+(sub?'-'+sub:''); }
function rotulo(id, host, user, fallback){
  const nome = host || fallback;
  const linha1 = nome ? '<span class="big">'+esc(nome)+'</span>' : '<span class="mono big">'+esc(id)+'</span>';
  const bits = [];
  if(user) bits.push(esc(user));
  if(nome) bits.push(esc(id));
  return linha1 + (bits.length ? '<div style="font-size:12px;color:var(--mut)">'+bits.join(' &middot; ')+'</div>' : '');
}
function quem(r){ if(!r.peer_id) return '<span style="color:var(--mut)">autenticando...</span>';
  return rotulo(r.peer_id, r.peer_hostname, r.peer_usuario, r.peer_nome)
       + (r.peer_bloqueada ? '<div style="font-size:12px;color:var(--warn)">bloqueio nao se aplica: ela e a origem</div>' : ''); }

function sentido(x, qual){
  const bloq = qual==='entrada' ? x.bloqueado : x.bloq_saida;
  const rot  = qual==='entrada' ? 'recebe' : 'inicia';
  const btn  = qual==='entrada' ? 'entrada' : 'saida';
  return bloq
    ? '<span class="pill ruim">bloqueado</span> <button class="liberar" onclick="alternar(\\''+esc(x.id)+'\\',\\''+btn+'\\',false)">liberar</button>'
    : '<span class="pill ok">'+rot+'</span> <button class="perigo" onclick="alternar(\\''+esc(x.id)+'\\',\\''+btn+'\\',true)">bloquear</button>';
}
function autzCel(x){
  if(x.autz==='ad') return '<span class="pill ok">AD</span> <span style="font-size:12px;color:var(--mut)">'+esc(x.autz_detalhe||'')+'</span>';
  if(x.autz==='licenciada'){
    const dias = Math.ceil((new Date(x.autz_detalhe)-new Date())/86400000);
    const c = dias<=7?'avisa':'ok';
    return '<span class="pill '+c+'">'+dias+' dia(s)</span><div style="font-size:12px;color:var(--mut)">ate '+hora(x.autz_detalhe)+'</div>';
  }
  if(x.autz==='expirada') return '<span class="pill ruim">expirada</span><div style="font-size:12px;color:var(--mut)">em '+hora(x.autz_detalhe)+'</div>';
  return '<span class="pill ruim">sem autorizacao</span>';
}
async function licenciar(id, host){
  const dias = prompt('Liberar "'+(host||id)+'" por quantos dias?\\n\\nOpcoes: 5, 30, 90 ou 365', '30');
  if(dias===null) return;
  const r = await fetch('/api/painel/licenca?token='+encodeURIComponent(tok),
    {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id,dias:parseInt(dias,10)})});
  const j = await r.json().catch(()=>({}));
  if(!r.ok){ alert('Falhou: '+(j.error||r.status)); return; }
  alert('Liberada por '+j.dias+' dia(s).\\n\\nToken: '+j.token+'\\nVence em: '+new Date(j.expira).toLocaleString('pt-BR'));
  carregar();
}
function revogar(id, host){ if(confirm('Revogar a licenca de "'+(host||id)+'"?')) acao('revogar',{id:id}); }
async function trocarModo(m){
  const msg = m==='aplicando'
    ? 'Ligar o modo APLICANDO?\\n\\nMaquinas sem autorizacao (fora do AD e sem licenca valida) passam a ser bloqueadas de verdade.'
    : 'Voltar para o modo OBSERVANDO?\\n\\nNinguem sera bloqueado por falta de autorizacao. Suspensoes manuais continuam valendo.';
  if(!confirm(msg)) return;
  await fetch('/api/painel/modo?token='+encodeURIComponent(tok),
    {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({modo:m})});
  carregar();
}
async function novoToken(){
  const dias = prompt("Codigo valido por quantos dias de uso?\\n\\nOpcoes: 5, 30, 90 ou 365", "30");
  if(dias===null) return;
  const obs = prompt("Anotacao (opcional) - ex.: nome do cliente ou da maquina", "") || "";
  const r = await fetch("/api/painel/token?token="+encodeURIComponent(tok),
    {method:"POST",headers:{"Content-Type":"application/json"},
     body:JSON.stringify({dias:parseInt(dias,10),obs:obs})});
  const j = await r.json().catch(()=>({}));
  if(!r.ok){ alert("Falhou: "+(j.error||r.status)); return; }
  const url = location.origin + "/ativar";
  prompt("Codigo gerado - copie e envie para a pessoa:\\n\\nPagina de ativacao: "+url, j.token);
  carregar();
}
function apagarToken(t){ if(confirm("Apagar este codigo? So funciona se ainda nao foi usado.")) acao("token-apagar",{token:t}); }
async function acao(rota, corpo){
  const r = await fetch('/api/painel/'+rota+'?token='+encodeURIComponent(tok),
    {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(corpo)});
  if(!r.ok) alert('Falhou: '+r.status);
  carregar();
}
function derrubar(id, conn){ if(confirm('Derrubar a sessao '+conn+' da maquina '+id+'?')) acao('kill',{id:id,conn_id:conn}); }
async function alternar(id, qual, bloquear){
  const txt = qual==='saida'
    ? (bloquear ? 'Impedir que a maquina '+id+' INICIE conexoes? As sessoes em que ela e a origem serao cortadas.'
                : 'Permitir que a maquina '+id+' inicie conexoes de novo?')
    : (bloquear ? 'Impedir que a maquina '+id+' RECEBA conexoes? As sessoes em andamento nela serao cortadas.'
                : 'Permitir que a maquina '+id+' receba conexoes de novo?');
  if(!confirm(txt)) return;
  const rota = qual==='saida' ? 'block-saida' : 'block';
  const r = await fetch('/api/painel/'+rota+'?token='+encodeURIComponent(tok),
    {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id,bloqueado:bloquear})});
  const j = await r.json().catch(()=>({}));
  if(!r.ok){ alert('Falhou: '+(j.error||r.status)); }
  else if(j.sessoes_cortadas){ alert(j.sessoes_cortadas+' sessao(oes) marcada(s) para corte.'); }
  carregar();
}
function suspender(id, b){
  const msg = b ? 'Bloquear o acesso A maquina '+id+'?\\n\\nToda conexao passara a exigir aprovacao manual nela, e as sessoes em andamento serao cortadas.'
                : 'Liberar o acesso a maquina '+id+'?';
  if(confirm(msg)) acao('block',{id:id, bloqueado:b});
}

async function carregar(){
  try{
    const r = await fetch('/api/sessions?token='+encodeURIComponent(tok));
    if(!r.ok){ document.getElementById('rodape').textContent='Token invalido ou ausente.'; return; }
    const d = await r.json();
    const bloq = new Set(d.dispositivos.filter(x=>x.bloqueado).map(x=>x.id));

    document.getElementById('ativas').innerHTML = d.ativas.length ? d.ativas.map(x =>
      '<tr><td><span class="dot '+(x.peer_id?'viva':'espera')+'"></span>'+(x.peer_id?'ativa':'aguardando')+'</td>'
      +'<td>'+quem(x)+'</td><td>'+rotulo(x.alvo_id,x.alvo_hostname,x.alvo_usuario,null)+(bloq.has(x.alvo_id)?' <span class="tag">suspensa</span>':'')
      +'</td><td>'+esc(x.tipo||'--')+'</td><td class="mono">'+esc(x.ip||'--')+'</td>'
      +'<td>'+hora(x.inicio)+' <span style="color:var(--mut)">('+dur(x.inicio)+')</span></td>'
      +'<td>'+(x.conn_id!=null?'<button class="perigo" onclick="derrubar(\\''+esc(x.alvo_id)+'\\','+x.conn_id+')">Derrubar</button>':'')+'</td></tr>').join('')
      : '<tr><td colspan="7" class="vazio">Nenhuma conexao ativa.</td></tr>';

    const q = (document.getElementById('filtro').value||'').toLowerCase().trim();
    const lista = q ? d.dispositivos.filter(x =>
        (x.hostname||'').toLowerCase().includes(q) ||
        (x.usuario||'').toLowerCase().includes(q) ||
        (x.id||'').toLowerCase().includes(q)) : d.dispositivos;
    document.getElementById('contaMaq').textContent =
      '(' + lista.length + (q ? ' de ' + d.dispositivos.length : '') + ')';
    document.getElementById('disp').innerHTML = lista.length ? lista.map(x =>
      '<tr><td><span class="dot '+(x.bloqueado?'blk':(x.online?'viva':'off'))+'"></span>'
      +(x.bloqueado?'nao aceita acesso':(x.online?'online':'offline'))+'</td>'
      +'<td class="big">'+esc(x.hostname||'--')+(x.so?'<div style="font-size:12px;color:var(--mut);font-weight:400">'+esc(x.so)+'</div>':'')+'</td>'
      +'<td>'+esc(x.usuario||'--')+'</td>'
      +'<td>'+autzCel(x)+'</td>'
      +'<td>'+sentido(x,'entrada')+'</td>'
      +'<td>'+sentido(x,'saida')+'</td>'
      +'<td class="mono">'+esc(x.id)+' <span style="color:var(--mut)">'+esc(ver(x.versao))+'</span></td>'
      +'<td>'+hora(x.visto_em)+'</td>'
      +'<td style="white-space:nowrap">'+(x.autz==='ad' ? ''
          : '<button onclick="licenciar(\\''+esc(x.id)+'\\',\\''+esc(x.hostname||'')+'\\')">'
            +(x.autz==='licenciada'?'Renovar':'Liberar por...')+'</button>')+'</td></tr>').join('')
      : '<tr><td colspan="9" class="vazio">'+(q?'Nenhuma maquina corresponde ao filtro.':'Nenhuma maquina reportou ainda.')+'</td></tr>';

    document.getElementById('urlAtivar').textContent = location.origin + '/ativar';
    document.getElementById('contaTk').textContent =
      '(' + d.tokens.filter(t=>!t.usado_em).length + ' disponivel(is))';
    document.getElementById('tokens').innerHTML = d.tokens.length ? d.tokens.map(t => {
      const usado = !!t.usado_em;
      const vencido = !usado && t.expira_resgate <= new Date().toISOString();
      const sit = usado ? '<span class="pill ok">usado por '+esc(t.usado_por)+'</span><div style="font-size:12px;color:var(--mut)">'+hora(t.usado_em)+'</div>'
        : (vencido ? '<span class="pill ruim">prazo de resgate vencido</span>'
                   : '<span class="pill">disponivel ate '+hora(t.expira_resgate)+'</span>');
      return '<tr><td class="mono'+(usado?'':' big')+'">'+esc(t.token)+'</td><td>'+t.dias+' dia(s)</td>'
        +'<td>'+esc(t.obs||'--')+'</td><td>'+sit+'</td><td>'+hora(t.criado)+'</td>'
        +'<td>'+(usado?'':'<button onclick="apagarToken(\\''+esc(t.token)+'\\')">Apagar</button>')+'</td></tr>';
    }).join('') : '<tr><td colspan="6" class="vazio">Nenhum codigo gerado ainda.</td></tr>';

    document.getElementById('hist').innerHTML = d.historico.length ? d.historico.map(x =>
      '<tr><td>'+(x.peer_id?rotulo(x.peer_id,x.peer_hostname,x.peer_usuario,x.peer_nome):'--')
      +'</td><td>'+rotulo(x.alvo_id,x.alvo_hostname,x.alvo_usuario,null)+'</td><td>'+esc(x.tipo||'--')+'</td><td class="mono">'+esc(x.ip||'--')
      +'</td><td>'+hora(x.inicio)+'</td><td>'+hora(x.fim)+'</td><td>'+dur(x.inicio,x.fim)+'</td>'
      +'<td>'+(x.encerrada_por==='painel'?'<span class="tag">painel</span>':'<span style="color:var(--mut)">normal</span>')+'</td></tr>').join('')
      : '<tr><td colspan="8" class="vazio">Nada no historico ainda.</td></tr>';

    const semAutz = d.dispositivos.filter(x=>!x.autorizada).length;
    const fx = document.getElementById('faixaModo');
    if(d.modo==='aplicando'){
      fx.className='faixa'; fx.innerHTML='<b>Modo APLICANDO</b> — maquinas sem autorizacao estao sendo bloqueadas. '
        +semAutz+' nesta situacao. <button onclick="trocarModo(\\'observando\\')">Voltar a observar</button>';
    } else {
      fx.className='faixa alerta'; fx.innerHTML='<b>Modo OBSERVANDO</b> — nada esta sendo bloqueado por falta de autorizacao. '
        +semAutz+' maquina(s) seriam bloqueadas ao aplicar. <button onclick="trocarModo(\\'aplicando\\')">Aplicar de verdade</button>'
        +(d.ad.length? '<div style="font-size:12px;color:var(--mut);margin-top:6px">AD: '
            +d.ad.map(a=>esc(a.dominio)+' ('+a.total+')').join(' &middot; ')+'</div>'
          : '<div style="font-size:12px;color:var(--mut);margin-top:6px">Nenhuma maquina do AD importada ainda.</div>');
    }

    document.getElementById('rodape').textContent =
      d.ativas.length+' ativa(s)  |  '+d.dispositivos.filter(x=>x.online).length+' maquina(s) online  |  '
      +d.dispositivos.filter(x=>x.bloqueado).length+' suspensa(s)  |  atualizado '+new Date().toLocaleTimeString('pt-BR');
  }catch(e){ document.getElementById('rodape').textContent='Falha ao consultar: '+e; }
}
document.getElementById('filtro').addEventListener('input', carregar);
carregar(); setInterval(carregar, 5000);
</script></body></html>"""


ATIVAR = """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ativar TopDesk</title><style>
:root{--bg:#fff;--fg:#1a1a1a;--mut:#6b7280;--bd:#e5e7eb;--card:#f9fafb;--ok:#388a31;--dang:#b91c1c}
@media(prefers-color-scheme:dark){:root{--bg:#15171a;--fg:#e8e8e8;--mut:#9aa0a6;--bd:#2c2f34;--card:#1c1f23;--ok:#45aa3d;--dang:#ef4444}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
padding:24px;background:var(--bg);color:var(--fg);font:15px/1.6 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.cx{width:100%;max-width:440px;border:1px solid var(--bd);border-radius:12px;background:var(--card);padding:28px}
h1{font-size:20px;margin:0 0 6px}p.sub{color:var(--mut);font-size:14px;margin:0 0 22px}
label{display:block;font-size:13px;color:var(--mut);margin:14px 0 5px}
input{width:100%;padding:11px 13px;border-radius:8px;border:1px solid var(--bd);
background:var(--bg);color:var(--fg);font:inherit}
input:focus{outline:2px solid var(--ok);outline-offset:1px}
button{margin-top:20px;width:100%;padding:12px;border-radius:8px;border:0;background:var(--ok);
color:#fff;font:inherit;font-weight:600;cursor:pointer}
button:disabled{opacity:.6;cursor:default}
.msg{margin-top:18px;padding:12px 14px;border-radius:8px;font-size:14px;display:none}
.msg.ok{display:block;border:1px solid var(--ok);color:var(--ok)}
.msg.erro{display:block;border:1px solid var(--dang);color:var(--dang)}
.dica{margin-top:18px;font-size:13px;color:var(--mut);border-top:1px solid var(--bd);padding-top:14px}
</style></head><body>
<div class="cx">
  <h1>Ativar TopDesk</h1>
  <p class="sub">Informe o codigo que voce recebeu e o ID da maquina.</p>
  <label for="tk">Codigo de ativacao</label>
  <input id="tk" autocomplete="off" spellcheck="false" placeholder="cole o codigo aqui">
  <label for="id">ID da maquina</label>
  <input id="id" autocomplete="off" inputmode="numeric" placeholder="ex.: 244 744 474">
  <button id="bt">Ativar</button>
  <div id="msg" class="msg"></div>
  <div class="dica">O ID aparece na tela inicial do TopDesk, abaixo do nome da maquina.
  Espacos podem ser digitados, sao ignorados.</div>
</div>
<script>
const bt=document.getElementById("bt"), msg=document.getElementById("msg");
function mostrar(ok,txt){ msg.className="msg "+(ok?"ok":"erro"); msg.textContent=txt; }
bt.addEventListener("click", async ()=>{
  const tk=document.getElementById("tk").value.trim();
  const id=document.getElementById("id").value.replace(/[^0-9]/g,"");
  if(!tk||!id){ mostrar(false,"Preencha o codigo e o ID."); return; }
  bt.disabled=true; bt.textContent="Ativando...";
  try{
    const r=await fetch("/api/ativar",{method:"POST",
      headers:{"Content-Type":"application/json"},body:JSON.stringify({token:tk,id:id})});
    const j=await r.json();
    mostrar(j.ok, j.msg||"Nao foi possivel ativar.");
    if(j.ok){ bt.textContent="Ativado"; return; }
  }catch(e){ mostrar(false,"Falha de conexao. Tente de novo."); }
  bt.disabled=false; bt.textContent="Ativar";
});
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):

    server_version = "TopDeskPainel/2.0"

    def log_message(self, fmt, *args):
        pass

    def responder(self, code, corpo=b"", tipo="application/json; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(corpo)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def json_ok(self, obj=None):
        self.responder(200, json.dumps(obj if obj is not None else {}).encode())

    def _token_recebido(self):
        return parse_qs(urlparse(self.path).query).get("token", [""])[0]

    def autorizado(self):
        return bool(TOKEN) and self._token_recebido() == TOKEN

    def autorizado_sync(self):
        """Aceita o token principal ou o restrito de importacao de AD."""
        t = self._token_recebido()
        return (bool(TOKEN) and t == TOKEN) or (bool(TOKEN_SYNC) and t == TOKEN_SYNC)

    def ler_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            return None
        try:
            return json.loads(self.rfile.read(n).decode("utf-8", "replace"))
        except Exception:
            return None

    def do_POST(self):
        self._despachar(self._post)

    def do_GET(self):
        self._despachar(self._get)

    def _despachar(self, fn):
        """Qualquer excecao vira 500 com a causa. Antes, a conexao caia sem
        resposta e o navegador so dizia 'Failed to fetch' - inutil para
        descobrir que faltava um arquivo no servidor."""
        try:
            fn()
        except Exception as e:
            import traceback
            traceback.print_exc()
            corpo = json.dumps({
                "error": type(e).__name__,
                "detalhe": str(e)[:400],
                "dica": ("Se citar um atributo ausente, provavelmente o"
                         " autorizacao.py no servidor esta desatualizado."),
            }).encode()
            try:
                self.responder(500, corpo)
            except Exception:
                pass

    def _post(self):
        rota = self.path.split("?")[0].rstrip("/")

        # --- chamados pelo cliente TopDesk (sem token, por natureza) ---
        if rota.startswith("/api/audit"):
            d = self.ler_json()
            if isinstance(d, dict):
                tipo = rota.rsplit("/", 1)[-1] or "conn"
                guardar_evento(tipo, d)
                if tipo == "conn":
                    try:
                        registrar_conn(d)
                    except Exception:
                        pass
            return self.json_ok()

        if rota == "/api/ativar":
            ip = self.client_address[0] if self.client_address else "?"
            if not pode_tentar(ip):
                return self.responder(429, json.dumps(
                    {"ok": False, "msg": "Muitas tentativas. Aguarde um minuto."}).encode())
            d = self.ler_json() or {}
            try:
                with _lock:
                    ok, msg = autz.resgatar(_con, d.get("token"), d.get("id"))
            except Exception:
                ok, msg = False, "Nao foi possivel ativar agora."
            return self.json_ok({"ok": ok, "msg": msg})

        if rota == "/api/heartbeat":
            d = self.ler_json()
            if isinstance(d, dict):
                try:
                    return self.json_ok(heartbeat(d))
                except Exception:
                    return self.json_ok()
            return self.json_ok()

        if rota == "/api/sysinfo":
            d = self.ler_json()
            if isinstance(d, dict):
                try:
                    registrar_sysinfo(d)
                except Exception:
                    pass
            # NAO responder "SYSINFO_UPDATED": isso liga is_pro() no cliente, que
            # passa a engolir falhas do connection manager (connection.rs:2491).
            # O custo e o cliente reenviar o sysinfo a cada ~2 min. Barato.
            return self.json_ok()

        if rota in ("/api/devices", "/api/login-options", "/api/login", "/api/record"):
            return self.json_ok()

        # --- acoes do painel (exigem token) ---
        if rota == "/api/painel/ad-sync":
            if not self.autorizado_sync():
                return self.responder(401, b'{"error":"nao autorizado"}')
            d = self.ler_json() or {}
            try:
                with _lock:
                    n = autz.sync_ad(_con, d.get("dominio"), d.get("hostnames") or [])
                return self.json_ok({"ok": True, "total": n})
            except ValueError as e:
                return self.responder(400, json.dumps({"error": str(e)}).encode())

        if rota.startswith("/api/painel/"):
            if not self.autorizado():
                return self.responder(401, b'{"error":"nao autorizado"}')
            d = self.ler_json() or {}

            # acoes que nao sao por dispositivo
            if rota.endswith("/modo"):
                m = str(d.get("modo") or "").strip()
                if m not in ("observando", "aplicando"):
                    return self.responder(400, b'{"error":"modo invalido"}')
                with _lock:
                    autz.cfg_set(_con, "modo", m)
                return self.json_ok({"ok": True, "modo": m})
            if rota.endswith("/token"):
                try:
                    with _lock:
                        res = autz.criar_token(_con, int(d.get("dias")), d.get("obs"))
                    return self.json_ok(res)
                except (TypeError, ValueError) as e:
                    return self.responder(400, json.dumps({"error": str(e)}).encode())
            if rota.endswith("/ad-remover"):
                try:
                    with _lock:
                        n = autz.remover_dominio(_con, d.get("dominio"))
                    return self.json_ok({"ok": True, "removidas": n})
                except ValueError as e:
                    return self.responder(400, json.dumps({"error": str(e)}).encode())
            if rota.endswith("/token-apagar"):
                with _lock:
                    autz.apagar_token(_con, str(d.get("token") or ""))
                return self.json_ok({"ok": True})
            dev = texto(d.get("id"))
            if not dev:
                return self.responder(400, b'{"error":"id ausente"}')

            if rota.endswith("/kill"):
                try:
                    marcar_kill(dev, int(d.get("conn_id")))
                except (TypeError, ValueError):
                    return self.responder(400, b'{"error":"conn_id invalido"}')
                return self.json_ok({"ok": True})
            if rota.endswith("/block"):
                definir_bloqueio(dev, bool(d.get("bloqueado")))
                return self.json_ok({"ok": True})
            if rota.endswith("/block-saida"):
                bloquear = bool(d.get("bloqueado"))
                with _lock:
                    autz.definir_bloqueio_saida(_con, dev, bloquear)
                # Nao enfileira cortes: o heartbeat avalia ao vivo. Ao liberar,
                # limpa qualquer residuo para o efeito ser imediato.
                cortadas = 0
                with _lock:
                    abertas = _con.execute(
                        "SELECT alvo_id, conn_id FROM sessao WHERE peer_id=? AND fim IS NULL"
                        " AND conn_id IS NOT NULL", (dev,)).fetchall()
                    cortadas = len(abertas)
                    if not bloquear:
                        for a in abertas:
                            _con.execute("UPDATE dispositivo SET matar='[]' WHERE id=?",
                                         (a["alvo_id"],))
                        _con.commit()
                return self.json_ok({"ok": True, "sessoes_cortadas": cortadas})
            if rota.endswith("/licenca"):
                try:
                    with _lock:
                        res = autz.emitir_licenca(_con, dev, int(d.get("dias")))
                    return self.json_ok(res)
                except (TypeError, ValueError) as e:
                    return self.responder(400, json.dumps({"error": str(e)}).encode())
            if rota.endswith("/revogar"):
                with _lock:
                    autz.revogar_licenca(_con, dev)
                return self.json_ok({"ok": True})
            return self.responder(404, b'{"error":"acao desconhecida"}')

        self.responder(404, b'{"error":"nao encontrado"}')

    def _get(self):
        rota = self.path.split("?")[0].rstrip("/")
        if rota in ("", "/"):
            if not self.autorizado():
                return self.responder(401, b"Token invalido ou ausente. Use /?token=...",
                                      "text/plain; charset=utf-8")
            return self.responder(200, PAGINA.encode("utf-8"), "text/html; charset=utf-8")
        if rota == "/api/sessions":
            if not self.autorizado():
                return self.responder(401, b'{"error":"nao autorizado"}')
            return self.json_ok(consultar())
        if rota == "/ativar":
            return self.responder(200, ATIVAR.encode("utf-8"), "text/html; charset=utf-8")
        if rota == "/api/login-options":
            return self.responder(200, b"[]")
        if rota == "/health":
            return self.json_ok({"ok": True})
        self.responder(404, b'{"error":"nao encontrado"}')


def main():
    if not TOKEN:
        raise SystemExit("Defina PAINEL_TOKEN antes de iniciar. Ex.:\n"
                         "  export PAINEL_TOKEN=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32)")
    init_db()
    limpar_antigos()
    srv = ThreadingHTTPServer((BIND, PORTA), Handler)
    print(f"Painel TopDesk (com controle) em http://{BIND}:{PORTA}/?token=***")
    print(f"Banco: {DB}")
    print("Clientes: POST /api/audit/conn e /api/heartbeat (sem token).")
    if TOKEN_SYNC:
        print("Token restrito de ad-sync: ATIVO")
    else:
        print("Token restrito de ad-sync: nao definido (PAINEL_TOKEN_SYNC)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()

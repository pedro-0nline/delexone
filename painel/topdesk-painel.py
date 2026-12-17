#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Painel DelexOne - ver quem esta conectado a quem, derrubar sessoes e suspender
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

import ipaddress
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from http.cookies import SimpleCookie

import autorizacao as autz

TOKEN = os.environ.get("PAINEL_TOKEN", "")
# Token restrito, so para /api/painel/ad-sync. Serve para deixar o exportador
# agendado em servidor de cliente sem expor o token principal, que suspende
# maquinas, emite licenca e troca o modo de operacao.
TOKEN_SYNC = os.environ.get("PAINEL_TOKEN_SYNC", "")
PORTA = int(os.environ.get("PAINEL_PORTA", "21114"))
BIND = os.environ.get("PAINEL_BIND", "0.0.0.0")
DB = os.environ.get("PAINEL_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "topdesk-painel.db"))

# Com a sessao remota aberta, o cliente embrulha a tela inicial e a de
# configuracoes em AbsorbPointer e cobre com um veu preto - trava o clique
# ate para quem esta fisicamente na maquina (common.dart, canBeBlocked).
# "Y" aqui destrava. Qualquer outro valor empurra vazio, que faz o cliente
# remover a opcao e voltar ao padrao, ou seja, bloqueado de novo.
PERMITIR_CONFIG_REMOTA = "Y" if os.environ.get(
    "PAINEL_CONFIG_REMOTA", "Y").strip().upper() in ("Y", "1", "SIM", "TRUE") else ""

# Opcoes iguais para todas as maquinas. As que dependem do estado de cada uma
# ficam em opcoes_da_estrategia().
OPCOES_GLOBAIS = {
    "allow-remote-config-modification": PERMITIR_CONFIG_REMOTA,
    # O auto-update instalaria o RustDesk oficial por cima do TopDesk. Vazio
    # remove a opcao no cliente (padrao = desligado), limpando quem ja marcou.
    # Builds a partir de 14/09/2026 tambem trancam isso no proprio cliente.
    "allow-auto-update": "",
}

MAX_BODY = 256 * 1024
RETENCAO_DIAS = 90
ONLINE_SEG = 60          # sem heartbeat por mais que isso = offline
GRACA_SEG = 120          # folga antes de encerrar sessao que o cliente nao confirma
ORFA_SEG = 1800          # maquina sumida por mais que isso: encerra a sessao aberta

# ---------------------------------------------------------------- HTTPS
# O painel e a pagina de ativacao passam a exigir HTTPS quando isto esta ligado.
# Os endpoints dos clientes (auditoria, heartbeat, sysinfo) continuam em HTTP:
# o cliente monta o endereco com http:// fixo no codigo (src/common.rs,
# get_api_server_), entao exigir TLS deles derrubaria a frota inteira.
#
# Padrao desligado de proposito: ligar sem o proxy pronto tranca voce fora.
EXIGIR_HTTPS = os.environ.get("PAINEL_EXIGIR_HTTPS", "").strip().lower() in (
    "1", "y", "yes", "true", "sim")

# A importacao de AD roda em servidor de cliente, por tarefa agendada, e hoje
# aponta para http://...:21114. Fica de fora ate voce atualizar os scripts.
ADSYNC_ACEITA_HTTP = os.environ.get("PAINEL_ADSYNC_HTTP", "1").strip().lower() not in (
    "0", "n", "no", "false", "nao")


def _redes(txt):
    saida = []
    for pedaco in txt.split(","):
        pedaco = pedaco.strip()
        if not pedaco:
            continue
        try:
            saida.append(ipaddress.ip_network(pedaco, strict=False))
        except ValueError:
            print("aviso: rede de proxy invalida, ignorada:", pedaco)
    return saida


# De quais origens vale a pena acreditar em X-Forwarded-*. A porta 21114 fica
# exposta na internet para os clientes; sem essa checagem qualquer um forjaria
# "X-Forwarded-Proto: https" e o HTTPS obrigatorio viraria enfeite.
PROXY_CONFIAVEL = _redes(os.environ.get(
    "PAINEL_PROXY_CONFIAVEL",
    "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128"))


def _esc(t):
    return (str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


def de_proxy_confiavel(ip):
    try:
        end = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(end in rede for rede in PROXY_CONFIAVEL)


PAGINA_HTTPS = """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Use HTTPS</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 400 400'%3E%3Crect width='400' height='400' rx='88' fill='%230F1312'/%3E%3Cg transform='translate(60 64) scale(.7)'%3E%3Crect x='40' y='62' width='320' height='220' rx='30' fill='none' stroke='%23F2F4F3' stroke-width='26'/%3E%3Cpath d='M200 282V330M128 340H272' stroke='%23F2F4F3' stroke-width='26' stroke-linecap='round' fill='none'/%3E%3Cpath d='M141.3 159.5A60 60 0 0 1 255.6 149.5' fill='none' stroke='%2339E15A' stroke-width='22' stroke-linecap='round'/%3E%3Cpolygon points='277.9,140.5 266.9,177.3 233.4,158.5' fill='%2339E15A'/%3E%3Cpath d='M258.7 184.5A60 60 0 0 1 144.4 194.5' fill='none' stroke='%2339E15A' stroke-width='22' stroke-linecap='round'/%3E%3Cpolygon points='122.1,203.5 133.1,166.7 166.6,185.5' fill='%2339E15A'/%3E%3C/g%3E%3C/svg%3E">
<meta name="theme-color" content="#0F1312">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Montserrat:ital,wght@0,400;0,500;0,600;0,700;1,800&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<style>
:root{color-scheme:light;--bg:#EEF2F0;--card:#F8FAF9;--fg:#0F1312;--mut:rgba(15,19,18,.66);
--bd:rgba(15,19,18,.16);--bd2:rgba(15,19,18,.4);--ac:#39E15A;--ok:#3F7D4E;--dang:#B83A2E;--dang-bg:rgba(184,58,46,.08)}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0F1312;--card:#161B19;--fg:#EEF2F0;
--mut:rgba(242,244,243,.66);--bd:rgba(242,244,243,.14);--bd2:rgba(242,244,243,.38);--ok:#7DBE8C;--dang:#F0786C;--dang-bg:rgba(240,120,108,.12)}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
background:var(--bg);color:var(--fg);font:14px/1.6 "JetBrains Mono","Courier New",monospace;-webkit-font-smoothing:antialiased}
.selo{display:flex;align-items:center;gap:10px;margin:0 0 22px;font-size:11px;font-weight:500;
letter-spacing:.14em;text-transform:uppercase;color:var(--mut)}
.selo svg{width:30px;height:30px;color:var(--fg);flex:none}
h1{margin:0 0 6px;font:800 italic 32px/1.1 "Montserrat",Arial,sans-serif;letter-spacing:-.01em}
h1 em{font-style:italic;color:var(--ac)}
.cx{max-width:520px;background:var(--card);border:1px solid var(--bd);border-top:3px solid var(--ac);padding:30px}
p{margin:0 0 14px;color:var(--mut)}
a{display:inline-block;margin-top:6px;padding:12px 20px;border:1px solid var(--fg);background:var(--fg);color:var(--bg);
font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;text-decoration:none;transition:.2s}
a:hover{background:var(--ac);border-color:var(--ac);color:#0F1312}
code{background:var(--bg);border:1px solid var(--bd);padding:2px 6px;font-size:12.5px}
</style></head><body><div class="cx">
<div class="selo"><svg viewBox="0 0 400 400" aria-hidden="true"><rect x="40" y="62" width="320" height="220" rx="30" fill="none" stroke="currentColor" stroke-width="26"/><path d="M200 282V330M128 340H272" stroke="currentColor" stroke-width="26" stroke-linecap="round" fill="none"/><path d="M141.3 159.5A60 60 0 0 1 255.6 149.5" fill="none" stroke="#39E15A" stroke-width="22" stroke-linecap="round"/><polygon points="277.9,140.5 266.9,177.3 233.4,158.5" fill="#39E15A"/><path d="M258.7 184.5A60 60 0 0 1 144.4 194.5" fill="none" stroke="#39E15A" stroke-width="22" stroke-linecap="round"/><polygon points="122.1,203.5 133.1,166.7 166.6,185.5" fill="#39E15A"/></svg><span>DelexOne</span></div>
<h1>Este endereco exige HTTPS</h1>
<p>Voce chegou por HTTP. O painel e a ativacao so respondem por conexao segura.</p>
<p>Abra <code>{{URL}}</code></p>
<a href="{{URL}}">Ir para o endereco seguro</a>
</div></body></html>"""

# ------------------------------------------------------------------------ login
# Login com a CONTA TECTOP (a mesma do Chat). Antes o painel so tinha um token
# compartilhado na URL. Agora:
#   1. a pessoa informa e-mail e senha;
#   2. o painel confere no Supabase da TecTop (grant_type=password). Conta
#      desativada no Chat esta banida no Auth e ja para aqui;
#   3. com a sessao da propria pessoa, pergunta ao banco atd_tem(<aba>): admin
#      OU quem tem a aba "Acesso Remoto" em Gestao de Usuarios > permissoes;
#   4. abre uma sessao propria (cookie HttpOnly), que vale SESSAO_HORAS.
#
# O PAINEL_TOKEN continua valendo nas rotas /api/ (scripts e automacoes), mas
# nao abre mais as telas.
#
# URL e chave publica do Supabase: PAINEL_SUPABASE_URL / PAINEL_SUPABASE_KEY ou,
# na falta, supabase.json ao lado deste arquivo ({"url": ..., "key": ...}). A
# chave e a PUBLICA (anon/publishable), a mesma que vai no navegador do Chat.
def _config_supabase():
    url = os.environ.get("PAINEL_SUPABASE_URL", "").strip()
    chave = os.environ.get("PAINEL_SUPABASE_KEY", "").strip()
    if not (url and chave):
        arq = os.path.join(os.path.dirname(os.path.abspath(__file__)), "supabase.json")
        try:
            with open(arq, encoding="utf-8") as f:
                cfg = json.load(f)
            url = url or str(cfg.get("url", "")).strip()
            chave = chave or str(cfg.get("key", "")).strip()
        except (OSError, ValueError):
            pass
    return url.rstrip("/"), chave


SUPABASE_URL, SUPABASE_KEY = _config_supabase()
ABA_PERMISSAO = os.environ.get("PAINEL_ABA", "acesso_remoto").strip() or "acesso_remoto"
SESSAO_HORAS = float(os.environ.get("PAINEL_SESSAO_HORAS", "10") or 10)
COOKIE_SESSAO = "td_sessao"

_sessoes = {}
_sess_lock = threading.Lock()


def criar_sessao(email, nome):
    sid = secrets.token_urlsafe(32)
    with _sess_lock:
        agora_s = time.time()
        for k in [k for k, v in _sessoes.items() if v["expira"] < agora_s]:
            _sessoes.pop(k, None)
        _sessoes[sid] = {"email": email, "nome": nome,
                         "expira": agora_s + SESSAO_HORAS * 3600}
    return sid


def ler_sessao(sid):
    if not sid:
        return None
    with _sess_lock:
        s_ = _sessoes.get(sid)
        if not s_:
            return None
        if s_["expira"] < time.time():
            _sessoes.pop(sid, None)
            return None
        return dict(s_)


def encerrar_sessao(sid):
    with _sess_lock:
        _sessoes.pop(sid, None)


def _supabase(caminho, corpo, token=None):
    """POST no Supabase. Devolve (status, json)."""
    req = urllib.request.Request(
        SUPABASE_URL + caminho,
        data=json.dumps(corpo).encode("utf-8"),
        method="POST",
        headers={"apikey": SUPABASE_KEY, "Content-Type": "application/json",
                 "Authorization": "Bearer " + (token or SUPABASE_KEY)})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "null")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8") or "null")
        except ValueError:
            return e.code, None


def entrar_tectop(email, senha):
    """(ok, nome_ou_mensagem). Nunca registra a senha."""
    if not (SUPABASE_URL and SUPABASE_KEY):
        return False, "Login nao configurado no servidor (supabase.json)."
    try:
        st, d = _supabase("/auth/v1/token?grant_type=password",
                          {"email": email, "password": senha})
    except (urllib.error.URLError, TimeoutError, OSError):
        return False, "Sem conexao com o servidor de login. Tente de novo."
    if st != 200 or not isinstance(d, dict) or not d.get("access_token"):
        msg = json.dumps(d or {}).lower()
        if "banned" in msg:
            return False, "Esta conta esta desativada."
        if "not confirmed" in msg:
            return False, "Confirme o e-mail da conta antes de entrar."
        return False, "E-mail ou senha incorretos."
    usuario = d.get("user") or {}
    meta = usuario.get("user_metadata") or {}
    nome = (meta.get("full_name") or meta.get("name") or usuario.get("email") or email)
    try:
        st2, pode = _supabase("/rest/v1/rpc/atd_tem", {"p_tab": ABA_PERMISSAO},
                              token=d["access_token"])
    except (urllib.error.URLError, TimeoutError, OSError):
        return False, "Sem conexao com o servidor de login. Tente de novo."
    if st2 != 200:
        return False, "A permissao Acesso Remoto ainda nao foi criada no Supabase (servidor/supabase.sql)."
    if pode is not True:
        return False, "Sua conta nao tem a permissao Acesso Remoto. Peca a um administrador."
    return True, str(nome)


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
    opcoes = dict(OPCOES_GLOBAIS)
    opcoes["approve-mode"] = "click" if bloqueado else ""
    return opcoes


def aplicar_estrategia_global():
    """A estrategia so viaja quando o strategy_ts do painel difere do que o
    cliente relata. Maquina que nunca foi bloqueada esta com 0 e jamais
    receberia as opcoes globais - por isso, quando elas mudam, bumpamos o
    carimbo de todo mundo uma vez."""
    assinatura = json.dumps(OPCOES_GLOBAIS, sort_keys=True)
    with _lock:
        if autz.cfg_get(_con, "estrategia_assinatura", "") == assinatura:
            return 0
        cur = _con.execute("UPDATE dispositivo SET strategy_ts=?", (int(time.time()),))
        n = cur.rowcount
        _con.commit()
        autz.cfg_set(_con, "estrategia_assinatura", assinatura)
    return n


def origem_proibida(peer_id, aplicando):
    """Quem acessa pode INICIAR conexao? Chamar com _lock tomado.

    Antes so a flag manual bloq_saida derrubava a sessao no destino. Uma
    maquina sem autorizacao (fora do AD e sem licenca) acessava livremente,
    porque o cliente nao aplica o veredito 'authz' que o painel envia -
    foi assim que a 'tpo' entrou na cv0004 em 09/11/2026.

    Agora quem decide e autz.pode_iniciar: bloqueio manual, falta de
    autorizacao e - quando a lista de operadores esta em uso - a conta do AD
    logada na origem. A sessao irregular cai no proximo heartbeat do destino
    (~3s durante sessao). Origem que nunca falou com o painel tambem cai:
    sem heartbeat nao ha como provar nada."""
    d = _con.execute("SELECT * FROM dispositivo WHERE id=?", (peer_id,)).fetchone()
    if d is None:
        return aplicando or autz.lista_saida_ativa(_con)
    return not autz.pode_iniciar(_con, d)[0]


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

        # Saneia sessoes "presas". O cliente so inclui a chave 'conns' quando ha
        # conexao ativa (src/hbbs_http/sync.rs: `if !conns.is_empty()`), logo a
        # AUSENCIA da chave significa nenhuma conexao - e e o unico sinal que
        # sobra quando o evento 'close' da auditoria se perde (queda de rede,
        # painel reiniciando, cliente morto a forca).
        ts_fim = agora()
        if tem_lista_conns and conns:
            marcas = ",".join("?" * len(conns))
            _con.execute(
                "UPDATE sessao SET fim=?, encerrada_por=COALESCE(encerrada_por,'cliente')"
                f" WHERE alvo_id=? AND fim IS NULL AND conn_id IS NOT NULL AND conn_id NOT IN ({marcas})",
                [ts_fim, dev] + conns,
            )
        else:
            # Nenhuma conexao no cliente: encerra tudo que estiver aberto,
            # inclusive sessao sem conn_id (que nenhuma regra fechava). A folga
            # evita matar sessao recem-aberta cujo heartbeat saiu antes de a
            # auditoria chegar.
            corte_sessao = datetime.fromtimestamp(time.time() - GRACA_SEG,
                                                  timezone.utc).isoformat(timespec="seconds")
            _con.execute(
                "UPDATE sessao SET fim=?, encerrada_por=COALESCE(encerrada_por,'cliente')"
                " WHERE alvo_id=? AND fim IS NULL AND inicio < ?",
                (ts_fim, dev, corte_sessao),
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
            aplicando = autz.cfg_get(_con, "modo", "observando") == "aplicando"
            abertas = _con.execute(
                "SELECT conn_id, peer_id FROM sessao"
                f" WHERE alvo_id=? AND fim IS NULL AND conn_id IN ({marcas})"
                " AND peer_id IS NOT NULL", [dev] + conns).fetchall()
            for row in abertas:
                if origem_proibida(row["peer_id"], aplicando):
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


def fechar_sessoes_orfas():
    """Maquina que sumiu com sessao aberta nunca manda o heartbeat que a
    encerraria. A linha ficaria com fim NULL para sempre: sai do 'Conectados
    agora' (que exige a maquina online) sem nunca entrar no historico. Encerra
    pelo ultimo sinal de vida dela. Exige o _lock ja tomado."""
    sumido = datetime.fromtimestamp(time.time() - ORFA_SEG,
                                    timezone.utc).isoformat(timespec="seconds")
    _con.execute(
        "UPDATE sessao SET"
        " fim=COALESCE((SELECT visto_em FROM dispositivo WHERE id=sessao.alvo_id), inicio),"
        " encerrada_por=COALESCE(encerrada_por,'cliente')"
        " WHERE fim IS NULL AND alvo_id IN"
        " (SELECT id FROM dispositivo WHERE visto_em IS NULL OR visto_em < ?)",
        (sumido,))


# --------------------------------------------------------------- consulta
def consultar():
    limite = datetime.fromtimestamp(time.time() - ONLINE_SEG,
                                    timezone.utc).isoformat(timespec="seconds")
    with _lock:
        fechar_sessoes_orfas()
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
            x["autz_saida"] = bool(x.get("autz_saida"))
            x["pode_iniciar"], x["iniciar_motivo"] = autz.pode_iniciar(_con, r)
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
        operadores = autz.listar_operadores(_con)
        lista_saida = autz.lista_saida_ativa(_con)
    return {"ativas": ativas, "historico": hist, "dispositivos": disp,
            "eventos_arquivo": arq, "modo": modo, "ad": ad, "tokens": tokens,
            "operadores": operadores, "lista_saida": lista_saida,
            "prazos": list(autz.PRAZOS_VALIDOS), "agora": agora()}


# Tela de login com a conta TecTop. O formulario posta em "entrar" (relativo),
# entao vale em remoto.tectop.com.br/ e em portal.tectop.com.br/remoto/ sem o
# servidor saber do hub. NAO e /api/login: essa rota e dos clientes TopDesk.
PAGINA_LOGIN = """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Painel DelexOne - Entrar</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 400 400'%3E%3Crect width='400' height='400' rx='88' fill='%230F1312'/%3E%3Cg transform='translate(60 64) scale(.7)'%3E%3Crect x='40' y='62' width='320' height='220' rx='30' fill='none' stroke='%23F2F4F3' stroke-width='26'/%3E%3Cpath d='M200 282V330M128 340H272' stroke='%23F2F4F3' stroke-width='26' stroke-linecap='round' fill='none'/%3E%3Cpath d='M141.3 159.5A60 60 0 0 1 255.6 149.5' fill='none' stroke='%2339E15A' stroke-width='22' stroke-linecap='round'/%3E%3Cpolygon points='277.9,140.5 266.9,177.3 233.4,158.5' fill='%2339E15A'/%3E%3Cpath d='M258.7 184.5A60 60 0 0 1 144.4 194.5' fill='none' stroke='%2339E15A' stroke-width='22' stroke-linecap='round'/%3E%3Cpolygon points='122.1,203.5 133.1,166.7 166.6,185.5' fill='%2339E15A'/%3E%3C/g%3E%3C/svg%3E">
<meta name="theme-color" content="#0F1312">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Montserrat:ital,wght@0,400;0,500;0,600;0,700;1,800&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<style>
:root{color-scheme:light;--bg:#EEF2F0;--card:#F8FAF9;--fg:#0F1312;--mut:rgba(15,19,18,.66);
--bd:rgba(15,19,18,.16);--bd2:rgba(15,19,18,.4);--ac:#39E15A;--ok:#3F7D4E;--dang:#B83A2E;--dang-bg:rgba(184,58,46,.08)}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0F1312;--card:#161B19;--fg:#EEF2F0;
--mut:rgba(242,244,243,.66);--bd:rgba(242,244,243,.14);--bd2:rgba(242,244,243,.38);--ok:#7DBE8C;--dang:#F0786C;--dang-bg:rgba(240,120,108,.12)}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
background:var(--bg);color:var(--fg);font:14px/1.6 "JetBrains Mono","Courier New",monospace;-webkit-font-smoothing:antialiased}
.selo{display:flex;align-items:center;gap:10px;margin:0 0 22px;font-size:11px;font-weight:500;
letter-spacing:.14em;text-transform:uppercase;color:var(--mut)}
.selo svg{width:30px;height:30px;color:var(--fg);flex:none}
h1{margin:0 0 6px;font:800 italic 32px/1.1 "Montserrat",Arial,sans-serif;letter-spacing:-.01em}
h1 em{font-style:italic;color:var(--ac)}
form{width:100%;max-width:400px;background:var(--card);border:1px solid var(--bd);border-top:3px solid var(--ac);padding:30px}
p{margin:0 0 20px;color:var(--mut);font-size:13px}
label{display:block;margin:14px 0 6px;font-size:11px;font-weight:500;letter-spacing:.14em;text-transform:uppercase;color:var(--mut)}
input{width:100%;box-sizing:border-box;padding:11px 12px;border:1px solid var(--bd2);background:var(--bg);color:var(--fg);font:inherit}
input:focus{outline:2px solid var(--ac);outline-offset:1px;border-color:var(--ac)}
button{margin-top:22px;width:100%;padding:13px;border:1px solid var(--fg);background:var(--fg);color:var(--bg);
font:inherit;font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;cursor:pointer;transition:.2s}
button:hover{background:var(--ac);border-color:var(--ac);color:#0F1312}
.erro{margin:0 0 6px;padding:9px 12px;border-left:3px solid var(--dang);background:var(--dang-bg);color:var(--dang);font-size:13px}
.rodape{margin:18px 0 0;font-size:11.5px;color:var(--mut);border-top:1px solid var(--bd);padding-top:14px}
</style></head><body>
<form method="post" action="entrar">
  <div class="selo"><svg viewBox="0 0 400 400" aria-hidden="true"><rect x="40" y="62" width="320" height="220" rx="30" fill="none" stroke="currentColor" stroke-width="26"/><path d="M200 282V330M128 340H272" stroke="currentColor" stroke-width="26" stroke-linecap="round" fill="none"/><path d="M141.3 159.5A60 60 0 0 1 255.6 149.5" fill="none" stroke="#39E15A" stroke-width="22" stroke-linecap="round"/><polygon points="277.9,140.5 266.9,177.3 233.4,158.5" fill="#39E15A"/><path d="M258.7 184.5A60 60 0 0 1 144.4 194.5" fill="none" stroke="#39E15A" stroke-width="22" stroke-linecap="round"/><polygon points="122.1,203.5 133.1,166.7 166.6,185.5" fill="#39E15A"/></svg><span>DelexOne</span></div>
  <h1>Painel <em>DelexOne</em></h1>
  <p>Entre com a sua conta de acesso.</p>
  {{ERRO}}
  <label for="email">E-mail</label>
  <input id="email" name="email" type="email" autocomplete="username" required autofocus value="{{EMAIL}}">
  <label for="senha">Senha</label>
  <input id="senha" name="senha" type="password" autocomplete="current-password" required>
  <button type="submit">Entrar</button>
  <p class="rodape">Acesso para quem tem a permissao Acesso Remoto.</p>
</form>
</body></html>
"""


PAGINA = """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Painel DelexOne</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 400 400'%3E%3Crect width='400' height='400' rx='88' fill='%230F1312'/%3E%3Cg transform='translate(60 64) scale(.7)'%3E%3Crect x='40' y='62' width='320' height='220' rx='30' fill='none' stroke='%23F2F4F3' stroke-width='26'/%3E%3Cpath d='M200 282V330M128 340H272' stroke='%23F2F4F3' stroke-width='26' stroke-linecap='round' fill='none'/%3E%3Cpath d='M141.3 159.5A60 60 0 0 1 255.6 149.5' fill='none' stroke='%2339E15A' stroke-width='22' stroke-linecap='round'/%3E%3Cpolygon points='277.9,140.5 266.9,177.3 233.4,158.5' fill='%2339E15A'/%3E%3Cpath d='M258.7 184.5A60 60 0 0 1 144.4 194.5' fill='none' stroke='%2339E15A' stroke-width='22' stroke-linecap='round'/%3E%3Cpolygon points='122.1,203.5 133.1,166.7 166.6,185.5' fill='%2339E15A'/%3E%3C/g%3E%3C/svg%3E">
<meta name="theme-color" content="#0F1312">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Montserrat:ital,wght@0,400;0,500;0,600;0,700;1,800&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<style>
/* ==========================================================================
   TOKENS  -  identidade DelexOne
   Fundo quase preto #0F1312 + branco #F2F4F3 + um unico acento verde #39E15A,
   tirados do kit de identidade da marca. Titulos em Montserrat. Verde/vermelho/ambar ficam so
   como cores de ESTADO (online, bloqueado, alerta), dessaturados para
   conversar com a marca - nunca como decoracao.
   ========================================================================== */
:root{
  color-scheme:light;
  --bg:#EEF2F0;
  --surf:#F8FAF9;
  --surf2:#E9EEEB;
  --surf3:#E2E8E4;
  --bd:rgba(15,19,18,.12);
  --bd2:rgba(15,19,18,.26);
  --fg:#0F1312;
  --mut:rgba(15,19,18,.66);
  --mut2:rgba(15,19,18,.46);

  /* acento da marca */
  --marca:#39E15A;
  --marca-forte:#1FA83F;
  --marca-fg:#0F1312;
  --marca-bg:rgba(57,225,90,.12);
  --marca-bd:rgba(57,225,90,.40);
  /* tinta: botao primario e item ativo invertem grafite/papel */
  --tinta:#0F1312;
  --tinta-fg:#EEF2F0;

  /* estado "ok/online" */
  --ok:#3F7D4E;
  --ok-bg:rgba(63,125,78,.10);
  --ok-bd:rgba(63,125,78,.32);

  --dang:#B83A2E;
  --dang-forte:#9C2F25;
  --dang-bg:rgba(184,58,46,.09);
  --dang-bd:rgba(184,58,46,.30);

  --roxo:#0F1312;
  --roxo-forte:#2A322E;

  --warn:#A87B12;
  --warn-bg:rgba(168,123,18,.10);
  --warn-bd:rgba(168,123,18,.32);

  --sombra:none;
  --sombra-md:0 2px 10px rgba(15,19,18,.10);
  --r:3px; --r-sm:2px;
  --cab-h:64px; --lat-w:224px; --lat-w-min:64px;
  --f-display:"Montserrat",Arial,sans-serif;
  --f-mono:"JetBrains Mono","Courier New",monospace;
}
/* escolha explicita do usuario vence o sistema, nos dois sentidos */
:root[data-tema="dark"]{
  color-scheme:dark;
  --bg:#0F1312;
  --surf:#161B19;
  --surf2:#1D2321;
  --surf3:#252C29;
  --bd:rgba(242,244,243,.12);
  --bd2:rgba(242,244,243,.26);
  --fg:#EEF2F0;
  --mut:rgba(242,244,243,.66);
  --mut2:rgba(242,244,243,.44);

  --marca:#39E15A;
  --marca-forte:#5BEA77;
  --marca-fg:#0F1312;
  --marca-bg:rgba(57,225,90,.16);
  --marca-bd:rgba(57,225,90,.42);
  --tinta:#EEF2F0;
  --tinta-fg:#0F1312;

  --ok:#7DBE8C;
  --ok-bg:rgba(125,190,140,.14);
  --ok-bd:rgba(125,190,140,.36);

  --dang:#F0786C;
  --dang-forte:#F48E84;
  --dang-bg:rgba(240,120,108,.14);
  --dang-bd:rgba(240,120,108,.38);

  --roxo:#EEF2F0;
  --roxo-forte:#FFFFFF;

  --warn:#E0B44A;
  --warn-bg:rgba(224,180,74,.14);
  --warn-bd:rgba(224,180,74,.36);

  --sombra:none;
  --sombra-md:0 2px 10px rgba(0,0,0,.40);
}
@media(prefers-color-scheme:dark){
  :root:not([data-tema="light"]){
    color-scheme:dark;
    --bg:#0F1312; --surf:#161B19; --surf2:#1D2321; --surf3:#252C29;
    --bd:rgba(242,244,243,.12); --bd2:rgba(242,244,243,.26);
    --fg:#EEF2F0; --mut:rgba(242,244,243,.66); --mut2:rgba(242,244,243,.44);
    --marca:#39E15A; --marca-forte:#5BEA77; --marca-fg:#0F1312;
    --marca-bg:rgba(57,225,90,.16); --marca-bd:rgba(57,225,90,.42);
    --tinta:#EEF2F0; --tinta-fg:#0F1312;
    --ok:#7DBE8C; --ok-bg:rgba(125,190,140,.14); --ok-bd:rgba(125,190,140,.36);
    --dang:#F0786C; --dang-forte:#F48E84;
    --dang-bg:rgba(240,120,108,.14); --dang-bd:rgba(240,120,108,.38);
    --roxo:#EEF2F0; --roxo-forte:#FFFFFF;
    --warn:#E0B44A; --warn-bg:rgba(224,180,74,.14); --warn-bd:rgba(224,180,74,.36);
    --sombra:none; --sombra-md:0 2px 10px rgba(0,0,0,.40);
  }
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
  font:13px/1.55 var(--f-mono);-webkit-font-smoothing:antialiased}
h1,h2,h3{margin:0;letter-spacing:-.01em}
::selection{background:var(--marca);color:#0F1312}
:focus-visible{outline:2px solid var(--marca);outline-offset:2px}
.sub{color:var(--mut);font-size:12.5px}
.mono{font-family:var(--f-mono);font-size:12.5px}
.nowrap{white-space:nowrap}

/* ==========================================================================
   MODULO: Header  -  fixo no topo
   ========================================================================== */
.cab{position:fixed;top:0;left:0;right:0;height:var(--cab-h);z-index:30;
  display:flex;align-items:center;gap:14px;padding:0 20px;
  background:var(--surf);border-bottom:1px solid var(--bd);box-shadow:var(--sombra)}
.cab .marca{display:flex;align-items:center;gap:11px;min-width:0}
.cab .logo{width:34px;height:34px;flex:none;color:var(--fg);
  display:flex;align-items:center;justify-content:center}
.cab .logo svg{width:34px;height:34px;display:block}
.cab .nomes{min-width:0}
.cab .nome-sis{font:800 italic 21px/1 var(--f-display);letter-spacing:.01em;color:var(--fg)}
.cab .nome-sis b{color:var(--marca);font-weight:800}
.cab .sub-sis{font-size:10.5px;font-weight:500;letter-spacing:.12em;text-transform:uppercase;color:var(--mut);line-height:1.3;margin-top:3px}
.cab .dir{margin-left:auto;display:flex;align-items:center;gap:9px}
.usuario{display:flex;align-items:center;gap:9px;padding-right:5px}
.avatar{width:31px;height:31px;border-radius:50%;flex:none;display:flex;
  align-items:center;justify-content:center;font-size:11px;font-weight:700;
  background:var(--tinta);color:var(--tinta-fg);letter-spacing:.04em}
.usuario .rot{font-size:12.5px;color:var(--fg);font-weight:600;line-height:1.2}
.usuario .rot small{display:block;font-size:11px;color:var(--mut);font-weight:400}
.sino{position:relative;width:36px;height:36px;border-radius:var(--r-sm);
  border:1px solid var(--bd);background:transparent;color:var(--mut);cursor:pointer;
  display:flex;align-items:center;justify-content:center;transition:.12s}
.sino:hover{border-color:var(--bd2);color:var(--fg);background:var(--surf2)}
.sino svg{width:17px;height:17px}
.sino .qt{position:absolute;top:-5px;right:-5px;min-width:17px;height:17px;padding:0 4px;
  border-radius:99px;background:var(--dang);color:#fff;font-size:10px;font-weight:700;
  display:flex;align-items:center;justify-content:center;border:2px solid var(--surf)}
.sino .qt[hidden]{display:none}
.tema{width:36px;height:36px;border-radius:var(--r-sm);border:1px solid var(--bd);
  background:transparent;color:var(--mut);cursor:pointer;display:flex;
  align-items:center;justify-content:center;transition:.12s}
.tema:hover{border-color:var(--bd2);color:var(--fg);background:var(--surf2)}
.tema svg{width:17px;height:17px}
.tema .lua{display:none}
:root[data-tema="dark"] .tema .sol{display:none}
:root[data-tema="dark"] .tema .lua{display:block}
@media(prefers-color-scheme:dark){
  :root:not([data-tema="light"]) .tema .sol{display:none}
  :root:not([data-tema="light"]) .tema .lua{display:block}
}

/* ==========================================================================
   MODULO: Sidebar
   ========================================================================== */
.lat{position:fixed;top:var(--cab-h);left:0;bottom:0;width:var(--lat-w);z-index:20;
  background:var(--surf);border-right:1px solid var(--bd);
  display:flex;flex-direction:column;padding:14px 12px;gap:4px;transition:width .16s}
:root[data-lat="min"] .lat{width:var(--lat-w-min);padding:14px 8px}
.lat-topo{display:flex;align-items:center;gap:8px;padding:0 8px 10px;margin-bottom:4px;
  border-bottom:1px solid var(--bd)}
.lat-topo .rot{font-size:10.5px;font-weight:500;letter-spacing:.14em;text-transform:uppercase;color:var(--mut2)}
.lat-topo button{margin-left:auto;width:26px;height:26px;flex:none;border-radius:6px;
  border:1px solid var(--bd);background:transparent;color:var(--mut);cursor:pointer;
  display:flex;align-items:center;justify-content:center;transition:.12s}
.lat-topo button:hover{border-color:var(--bd2);color:var(--fg);background:var(--surf2)}
.lat-topo button svg{width:13px;height:13px;transition:transform .16s}
:root[data-lat="min"] .lat-topo .rot{display:none}
:root[data-lat="min"] .lat-topo{justify-content:center;padding-left:0;padding-right:0}
:root[data-lat="min"] .lat-topo button{margin:0}
:root[data-lat="min"] .lat-topo button svg{transform:rotate(180deg)}
.item{display:flex;align-items:center;gap:11px;padding:9px 11px;border-radius:var(--r-sm);
  border:0;background:transparent;color:var(--mut);font:inherit;font-size:13.5px;
  cursor:pointer;text-align:left;width:100%;transition:.12s;position:relative}
.item:hover{background:var(--surf3);color:var(--fg)}
.item.ativo{background:var(--tinta);color:var(--tinta-fg);font-weight:500}
.item.ativo:hover{background:var(--tinta)}
/* barra verde da marca marcando o item ativo */
.item.ativo::before{content:"";position:absolute;left:0;top:50%;width:4px;height:14px;
  transform:translateY(-50%);background:var(--marca)}
.item svg{width:17px;height:17px;flex:none}
.item .txt{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.item .qt{font-size:11px;font-variant-numeric:tabular-nums;opacity:.75}
:root[data-lat="min"] .item{justify-content:center;padding:9px 0}
:root[data-lat="min"] .item .txt,:root[data-lat="min"] .item .qt{display:none}

/* ==========================================================================
   MODULO: Navegacao de conteudo  -  trilha + voltar
   ========================================================================== */
.cont{margin-left:var(--lat-w);padding:calc(var(--cab-h) + 20px) 24px 64px;transition:margin-left .16s}
:root[data-lat="min"] .cont{margin-left:var(--lat-w-min)}
.trilha{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:16px}
.trilha .voltar{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;
  border-radius:99px;border:1px solid var(--bd2);background:var(--surf);color:var(--fg);
  font:inherit;font-size:12.5px;cursor:pointer;box-shadow:var(--sombra);transition:.12s}
.trilha .voltar:hover{border-color:var(--marca);color:var(--marca)}
.trilha .voltar[hidden]{display:none}
.trilha .cam{font-size:12.5px;color:var(--mut);display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.trilha .cam b{color:var(--fg);font-weight:600}
.trilha .sep{color:var(--mut2)}

/* ==========================================================================
   MODULO: Cards
   ========================================================================== */
.card{background:var(--surf);border:1px solid var(--bd);border-radius:var(--r);
  margin-bottom:20px;overflow:hidden;box-shadow:var(--sombra);scroll-margin-top:calc(var(--cab-h) + 16px)}
.card-h{padding:16px 20px;border-bottom:1px solid var(--bd);
  display:flex;align-items:flex-start;gap:14px;flex-wrap:wrap}
.card-h>div:first-child{flex:1 1 420px;min-width:0}
.card-h .tit{font:700 23px/1.1 var(--f-display);letter-spacing:-.005em}
.card-h .desc{font-size:12.5px;color:var(--mut);margin-top:3px;max-width:96ch}
.card-h .desc b{color:var(--fg);font-weight:600}
.card-h .acoes{margin-left:auto;display:flex;gap:8px;align-items:center}
.card-h .cnt{font-size:12.5px;color:var(--mut);white-space:nowrap}

/* ==========================================================================
   MODULO: Botoes
   ========================================================================== */
button{font:inherit}
.bt{display:inline-flex;align-items:center;gap:7px;padding:7px 14px;border-radius:var(--r-sm);
  border:1px solid var(--bd2);background:var(--surf);color:var(--fg);cursor:pointer;
  font-size:12.5px;font-weight:500;white-space:nowrap;transition:.12s}
a.bt{text-decoration:none}
.bt:hover{background:var(--surf3);border-color:var(--mut2)}
.bt:disabled{opacity:.4;cursor:default}
.bt:disabled:hover{background:var(--surf);border-color:var(--bd2)}
.bt.verde{background:var(--tinta);border-color:var(--tinta);color:var(--tinta-fg);font-weight:700;
  letter-spacing:.06em;text-transform:uppercase;font-size:11.5px}
.bt.verde:hover{background:var(--marca);border-color:var(--marca);color:var(--marca-fg)}
.bt.vermelho{background:var(--dang);border-color:var(--dang);color:#fff;font-weight:600}
.bt.vermelho:hover{background:var(--dang-forte);border-color:var(--dang-forte)}
.bt.roxo{background:transparent;border-color:var(--marca);color:var(--marca);font-weight:700}
.bt.roxo:hover{background:var(--marca);border-color:var(--marca);color:var(--marca-fg)}
.bt.fantasma{background:transparent;border-color:var(--bd);color:var(--mut)}
.bt.fantasma:hover{color:var(--fg);border-color:var(--bd2);background:var(--surf2)}

select{appearance:none;-webkit-appearance:none;font:inherit;font-size:12.5px;
  padding:7px 30px 7px 12px;border-radius:var(--r-sm);border:1px solid var(--bd2);
  background:var(--surf);color:var(--fg);cursor:pointer;transition:.12s;
  background-image:url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='%238A959B' stroke-width='1.7' stroke-linecap='round' stroke-linejoin='round'><path d='M4 6.5l4 4 4-4'/></svg>");
  background-repeat:no-repeat;background-position:right 10px center;background-size:14px}
select:hover{border-color:var(--mut2)}
select:focus{outline:none;border-color:var(--marca);box-shadow:0 0 0 3px var(--marca-bg)}

/* ==========================================================================
   MODULO: Abas horizontais arredondadas
   ========================================================================== */
.abas{display:inline-flex;gap:3px;padding:3px;border-radius:99px;
  background:var(--surf3);border:1px solid var(--bd)}
.abas button{border:0;background:transparent;color:var(--mut);font:inherit;font-size:12.5px;
  padding:6px 14px;border-radius:99px;cursor:pointer;transition:.12s;white-space:nowrap}
.abas button:hover{color:var(--fg)}
.abas button.sel{background:var(--surf);color:var(--fg);font-weight:600;box-shadow:var(--sombra)}
:root[data-tema="dark"] .abas button.sel{background:var(--surf2);box-shadow:none;
  border:1px solid var(--bd2);padding:5px 13px}
@media(prefers-color-scheme:dark){
  :root:not([data-tema="light"]) .abas button.sel{background:var(--surf2);box-shadow:none;
    border:1px solid var(--bd2);padding:5px 13px}
}

/* ==========================================================================
   MODULO: Badges / status
   Fundo translucido da cor + texto na cor solida, nos dois temas.
   ========================================================================== */
.badge{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;font-weight:600;
  padding:3px 10px;border-radius:99px;border:1px solid;white-space:nowrap}
.badge.ok{color:var(--ok);border-color:var(--ok-bd);background:var(--ok-bg)}
.badge.ruim{color:var(--dang);border-color:var(--dang-bd);background:var(--dang-bg)}
.badge.warn{color:var(--warn);border-color:var(--warn-bd);background:var(--warn-bg)}
.badge.neutro{color:var(--mut);border-color:var(--bd2);background:var(--surf3)}
.d{display:inline-block;width:8px;height:8px;border-radius:50%;flex:none}
.d.ok{background:var(--ok)}
.d.off{background:var(--mut2)}
.d.dang{background:var(--dang)}
.d.warn{background:var(--warn)}
.est{display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--mut);white-space:nowrap}

/* ==========================================================================
   MODULO: KPIs e filtros
   ========================================================================== */
.kpis{display:flex;gap:8px;flex-wrap:wrap;padding:14px 20px;border-bottom:1px solid var(--bd)}
.kpi{display:flex;align-items:center;gap:8px;padding:8px 14px;border-radius:99px;
  border:1px solid var(--bd);background:var(--surf2);color:var(--mut);
  cursor:pointer;font-size:12.5px;transition:.12s}
.kpi:hover{border-color:var(--bd2);color:var(--fg)}
.kpi.sel{border-color:var(--marca-bd);background:var(--marca-bg);color:var(--marca)}
.kpi b{font-size:15px;color:var(--fg);font-variant-numeric:tabular-nums}
.kpi.sel b{color:var(--marca)}
.filtros{display:flex;gap:10px;flex-wrap:wrap;align-items:center;padding:14px 20px;
  border-bottom:1px solid var(--bd);background:var(--surf2)}
.busca{position:relative;flex:1 1 230px;max-width:330px}
.busca input{width:100%;padding:8px 12px 8px 34px;border-radius:var(--r-sm);
  border:1px solid var(--bd2);background:var(--surf);color:var(--fg);font:inherit;transition:.12s}
.busca input:focus{outline:none;border-color:var(--marca);box-shadow:0 0 0 3px var(--marca-bg)}
.busca svg{position:absolute;left:11px;top:50%;transform:translateY(-50%);
  width:15px;height:15px;color:var(--mut2);pointer-events:none}
.rot-f{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut2);font-weight:600}
.par{display:flex;align-items:center;gap:10px}
.chips{display:flex;gap:8px;flex-wrap:wrap;padding:0 20px}
.chips:not(:empty){padding:12px 20px;border-bottom:1px solid var(--bd)}
.chip{display:inline-flex;align-items:center;gap:7px;font-size:12px;padding:4px 6px 4px 12px;
  border-radius:99px;border:1px solid var(--bd2);background:var(--surf2);color:var(--fg)}
.chip span{color:var(--mut)}
.chip button{border:0;background:transparent;color:var(--mut);cursor:pointer;font:inherit;
  line-height:1;padding:2px 6px;border-radius:50%}
.chip button:hover{background:var(--dang-bg);color:var(--dang)}
.chip.limpar{cursor:pointer;border-style:dashed;color:var(--mut)}
.chip.limpar:hover{color:var(--fg);border-color:var(--bd2)}

/* ==========================================================================
   MODULO: Tabela / lista de maquinas
   ========================================================================== */
.rolo{overflow:auto;max-height:calc(100vh - 340px);min-height:220px}
.rolo.curto{max-height:320px}
table{width:100%;border-collapse:separate;border-spacing:0;font-variant-numeric:tabular-nums}
th{text-align:left;font-size:10.5px;text-transform:uppercase;letter-spacing:.12em;
  color:var(--mut2);font-weight:500;padding:0 16px;height:38px;white-space:nowrap;
  background:var(--surf2);border-bottom:1px solid var(--bd);position:sticky;top:0;z-index:3}
td{padding:11px 16px;border-bottom:1px solid var(--bd);vertical-align:middle}
tbody tr:hover td{background:var(--surf2)}
tbody tr:last-child td{border-bottom:0}
.vazio{padding:36px 16px;color:var(--mut);text-align:center}
.nome{font-size:13.5px;font-weight:700;letter-spacing:-.01em;line-height:1.3}
.meta{font-size:12px;color:var(--mut);margin-top:2px;font-weight:400}
.meta i{font-style:normal;color:var(--mut2);margin:0 6px}
tr.gh td{background:var(--surf3);border-bottom:1px solid var(--bd);cursor:pointer;
  padding:10px 16px;position:sticky;top:38px;z-index:2}
tr.gh:hover td{background:var(--surf3);filter:brightness(.985)}
:root[data-tema="dark"] tr.gh:hover td{filter:brightness(1.12)}
@media(prefers-color-scheme:dark){:root:not([data-tema="light"]) tr.gh:hover td{filter:brightness(1.12)}}
.gnome{font-weight:700;font-size:13px;letter-spacing:.02em}
.gcnt{font-size:12px;color:var(--mut);margin-left:14px}
.gcnt.ruim{color:var(--dang)}
.meta.ruim{color:var(--dang)}
.caret{display:inline-block;width:10px;color:var(--mut);transition:transform .12s;margin-right:9px}
tr.gh.aberto .caret{transform:rotate(90deg)}
.sw{position:relative;width:38px;height:21px;border-radius:99px;border:1px solid var(--bd2);
  background:var(--surf3);padding:0;cursor:pointer;transition:.14s;display:block}
.sw::after{content:"";position:absolute;top:2px;left:2px;width:15px;height:15px;border-radius:50%;
  background:var(--mut2);transition:.14s}
.sw.on{background:var(--ok-bg);border-color:var(--ok-bd)}
.sw.on::after{left:19px;background:var(--ok)}
.sw.off{background:var(--dang-bg);border-color:var(--dang-bd)}
.sw.off::after{background:var(--dang)}
/* sem bloqueio manual, mas a regra (operadores/autorizacao) impede de iniciar */
.sw.on.regra{background:var(--surf3);border-color:var(--bd2)}
.sw.on.regra::after{background:var(--mut2)}
.sw:hover{border-color:var(--fg)}
.pag{display:flex;align-items:center;gap:10px;padding:12px 20px;border-top:1px solid var(--bd);
  color:var(--mut);font-size:12.5px;flex-wrap:wrap;background:var(--surf2)}
.pag .dir{margin-left:auto;display:flex;gap:8px;align-items:center}

/* ==========================================================================
   MODULO: Faixa de modo
   ========================================================================== */
.faixa{display:flex;align-items:center;gap:16px;flex-wrap:wrap;padding:15px 20px;
  border-radius:var(--r);border:1px solid var(--bd);background:var(--surf);
  margin-bottom:20px;border-left:3px solid var(--marca);box-shadow:var(--sombra)}
.faixa.alerta{border-left-color:var(--warn)}
.faixa .txt{flex:1 1 320px}
.faixa .tit{font:700 20px/1.15 var(--f-display);margin-bottom:3px}

/* ==========================================================================
   MODULO: Modal
   ========================================================================== */
.modal{position:fixed;inset:0;background:rgba(10,14,16,.55);backdrop-filter:blur(2px);
  display:flex;align-items:center;justify-content:center;z-index:60;padding:20px}
/* o atributo hidden perde para o display:flex acima se nao for reforcado aqui */
.modal[hidden]{display:none}
.modal-c{background:var(--surf);border:1px solid var(--bd2);border-radius:var(--r);
  padding:24px;max-width:470px;width:100%;box-shadow:var(--sombra-md),0 18px 50px rgba(0,0,0,.22)}
.modal-c h3{margin:0 0 8px;font:700 25px/1.1 var(--f-display)}
.modal-c p{margin:0 0 18px;color:var(--mut);font-size:13px}
.modal-c p b{color:var(--fg)}
.modal-c .linha{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.modal-c input{width:100%;padding:9px 12px;border-radius:var(--r-sm);border:1px solid var(--bd2);
  background:var(--surf2);color:var(--fg);font:inherit;margin-bottom:16px}
.modal-c input:focus{outline:none;border-color:var(--marca);box-shadow:0 0 0 3px var(--marca-bg)}
.modal-c .fim{display:flex;gap:8px;justify-content:flex-end}
.codigo{font-family:var(--f-mono);font-size:16px;
  background:var(--surf2);border:1px solid var(--bd);border-radius:var(--r-sm);padding:14px;
  word-break:break-all;-webkit-user-select:all;user-select:all;margin-bottom:16px}
.dados{border:1px solid var(--bd);border-radius:var(--r-sm);overflow:hidden;margin-bottom:16px}
.dados div{display:flex;gap:12px;padding:9px 13px;border-bottom:1px solid var(--bd);font-size:12.5px}
.dados div:last-child{border-bottom:0}
.dados span{color:var(--mut);min-width:118px}
.dados b{font-weight:600;word-break:break-all}

/* ==========================================================================
   Responsivo  -  tablet e notebook
   ========================================================================== */
@media(max-width:1080px){
  .usuario .rot{display:none}
}
@media(max-width:900px){
  :root{--lat-w:0px;--lat-w-min:0px}
  .lat{display:none}
  .cont{margin-left:0;padding:calc(var(--cab-h) + 16px) 14px 48px}
  .cab{padding:0 14px;gap:10px}
  .cab .sub-sis{display:none}
  .rolo{max-height:none}
  th{position:static}
  tr.gh td{position:static}
}
</style></head><body>

<!-- ===================== MODULO: Header ===================== -->
<header class="cab">
  <div class="marca">
    <div class="logo">
      <svg viewBox="0 0 400 400" aria-hidden="true"><rect x="40" y="62" width="320" height="220" rx="30" fill="none" stroke="currentColor" stroke-width="26"/><path d="M200 282V330M128 340H272" stroke="currentColor" stroke-width="26" stroke-linecap="round" fill="none"/><path d="M141.3 159.5A60 60 0 0 1 255.6 149.5" fill="none" stroke="#39E15A" stroke-width="22" stroke-linecap="round"/><polygon points="277.9,140.5 266.9,177.3 233.4,158.5" fill="#39E15A"/><path d="M258.7 184.5A60 60 0 0 1 144.4 194.5" fill="none" stroke="#39E15A" stroke-width="22" stroke-linecap="round"/><polygon points="122.1,203.5 133.1,166.7 166.6,185.5" fill="#39E15A"/></svg>
    </div>
    <div class="nomes">
      <div class="nome-sis">DELEX<b>ONE</b></div>
      <div class="sub-sis">Conectando voc&ecirc; ao que importa</div>
    </div>
  </div>
  <div class="dir">
    <div class="usuario">
      <div class="avatar">TS</div>
      <div class="rot">Acesso administrativo<small id="cabModo">&mdash;</small></div>
    </div>
    <button class="bt fantasma" data-acao="perfil">Meu Perfil</button>
    <button class="sino" data-acao="sino" title="Maquinas sem autorizacao" aria-label="Notificacoes">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
        stroke-linecap="round" stroke-linejoin="round">
        <path d="M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/>
      </svg>
      <span class="qt" id="sinoQt" hidden>0</span>
    </button>
    <button class="bt fantasma" data-acao="sair">Sair</button>
    <button class="tema" data-acao="tema" title="Alternar tema claro/escuro" aria-label="Alternar tema">
      <svg class="sol" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
        stroke-linecap="round" stroke-linejoin="round">
        <circle cx="12" cy="12" r="4.2"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>
      </svg>
      <svg class="lua" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
        stroke-linecap="round" stroke-linejoin="round">
        <path d="M20.5 14.6A8.5 8.5 0 0 1 9.4 3.5a8.5 8.5 0 1 0 11.1 11.1z"/>
      </svg>
    </button>
  </div>
</header>

<!-- ===================== MODULO: Sidebar ===================== -->
<aside class="lat">
  <div class="lat-topo">
    <span class="rot">MENU</span>
    <button data-acao="lat" title="Recolher menu" aria-label="Recolher menu">
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.9"
        stroke-linecap="round" stroke-linejoin="round"><path d="M10 3.5L5.5 8l4.5 4.5"/></svg>
    </button>
  </div>
  <button class="item" data-acao="ir" data-sec="secAtivas">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
      stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h4l2-6 2 12 2-6h4"/></svg>
    <span class="txt">Conectados</span><span class="qt" id="navAtivas"></span>
  </button>
  <button class="item" data-acao="ir" data-sec="secMaquinas">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
      stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="4" width="19" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>
    <span class="txt">Maquinas</span><span class="qt" id="navMaq"></span>
  </button>
  <button class="item" data-acao="ir" data-sec="secTokens">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
      stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="12" r="4"/><path d="M12 12h9M18 12v3.5M15.5 12v2.5"/></svg>
    <span class="txt">Tokens</span><span class="qt" id="navTk"></span>
  </button>
  <button class="item" data-acao="ir" data-sec="secOper">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
      stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="3.4"/><path d="M5 20c0-3.6 3.1-5.6 7-5.6s7 2 7 5.6"/></svg>
    <span class="txt">Operadores</span><span class="qt" id="navOper"></span>
  </button>
  <button class="item" data-acao="ir" data-sec="secHist">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
      stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></svg>
    <span class="txt">Historico</span>
  </button>
  <button class="item" data-acao="ir" data-sec="secInst">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
      stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12M7 10l5 5 5-5M4 19h16"/></svg>
    <span class="txt">Instaladores</span><span class="qt" id="navInst"></span>
  </button>
</aside>

<main class="cont">

  <!-- ============ MODULO: Navegacao de conteudo ============ -->
  <nav class="trilha">
    <button class="voltar" id="voltar" data-acao="chip-limpar" hidden>
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.9"
        stroke-linecap="round" stroke-linejoin="round" style="width:13px;height:13px">
        <path d="M10 3.5L5.5 8l4.5 4.5"/></svg> Voltar
    </button>
    <div class="cam">DelexOne <span class="sep">&rsaquo;</span>
      <b>Painel DelexOne</b> <span class="sep">&rsaquo;</span>
      <span id="trilhaSec">Maquinas</span></div>
  </nav>

  <div id="faixaModo" class="faixa"></div>

  <section class="card" id="secAtivas">
    <div class="card-h">
      <div><div class="tit">Conectados agora</div>
        <div class="desc">Sessoes em andamento neste momento, com origem e destino.</div></div>
      <div class="acoes"><span class="cnt" id="contaAtivas"></span></div>
    </div>
    <div class="rolo curto"><table>
      <thead><tr><th>Estado</th><th>Quem acessa</th><th>Maquina acessada</th><th>Tipo</th>
      <th>IP de origem</th><th>Desde</th><th></th></tr></thead>
      <tbody id="ativas"></tbody></table></div>
  </section>

  <section class="card" id="secMaquinas">
    <div class="card-h">
      <div><div class="tit">Maquinas</div>
        <div class="desc"><b>Recebe</b> controla conexoes que chegam na maquina.
          <b>Inicia</b> controla conexoes que ela abre para outras &mdash; bloquear corta na hora
          as sessoes em que ela e a origem. Quando a lista de <b>Operadores</b> esta
          em uso, iniciar depende tambem da conta do AD logada na maquina &mdash;
          use <b>Liberar inicio</b> para abrir excecao a uma maquina.
          A coluna <b>Autorizacao</b> mostra a licenca:
          ela informa e vence, mas quem bloqueia e voce. Tudo reversivel.</div></div>
      <div class="acoes"><span class="cnt" id="contaMaq"></span></div>
    </div>
    <div class="kpis" id="kpis"></div>
    <div class="filtros">
      <div class="busca">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
          stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
        <input id="busca" type="search" placeholder="Maquina, usuario, ID ou SO..."
          autocomplete="off" spellcheck="false">
      </div>
      <div class="abas" id="segStatus">
        <button data-acao="f-status" data-v="todos">Todos</button>
        <button data-acao="f-status" data-v="online">Online</button>
        <button data-acao="f-status" data-v="offline">Offline</button>
        <button data-acao="f-status" data-v="bloqueadas">Bloqueadas</button>
      </div>
      <select id="selAutz" aria-label="Autorizacao">
        <option value="todos">Autorizacao: todas</option>
        <option value="ad">No AD</option>
        <option value="licenciada">Licenciada</option>
        <option value="vencendo">Vence em 7 dias</option>
        <option value="nautz">Sem autorizacao (inclui expirada)</option>
        <option value="expirada">Expirada</option>
        <option value="sem">Nunca autorizada</option>
      </select>
      <select id="selSite" aria-label="Site"></select>
      <div class="par">
        <span class="rot-f">Agrupar</span>
        <div class="abas" id="segAgrup">
          <button data-acao="agrup" data-v="site">Site</button>
          <button data-acao="agrup" data-v="dominio">Dominio</button>
          <button data-acao="agrup" data-v="nenhum">Lista</button>
        </div>
      </div>
    </div>
    <div class="chips" id="chips"></div>
    <div class="rolo"><table>
      <thead><tr><th style="width:1%"></th><th>Maquina</th><th>Usuario logado</th><th>Autorizacao</th>
      <th style="width:1%">Recebe</th><th style="width:1%">Inicia</th><th>Ultimo contato</th>
      <th style="width:1%"></th></tr></thead>
      <tbody id="disp"></tbody></table></div>
    <div class="pag" id="pag"></div>
  </section>

  <section class="card" id="secTokens">
    <div class="card-h">
      <div><div class="tit">Tokens de ativacao</div>
        <div class="desc">A pessoa abre <b><span id="urlAtivar"></span></b> na maquina,
          cola o codigo e informa o <b>ID</b> que aparece na tela inicial do DelexOne.
          Use <b>Copiar convite</b> para mandar as instrucoes prontas.
          Cada codigo vale para uma maquina e some depois de usado.</div></div>
      <div class="acoes"><span class="cnt" id="contaTk"></span>
        <button class="bt verde" data-acao="token-novo">Gerar codigo</button></div>
    </div>
    <div class="rolo curto"><table>
      <thead><tr><th>Codigo</th><th>Vale por</th><th>Anotacao</th><th>Situacao</th><th>Criado</th><th></th></tr></thead>
      <tbody id="tokens"></tbody></table></div>
  </section>

  <section class="card" id="secOper">
    <div class="card-h">
      <div><div class="tit">Quem pode iniciar acesso</div>
        <div class="desc">Iniciar conexao e permissao de <b>pessoa</b>, nao de maquina:
          vale a conta do <b>AD logada na maquina de origem</b> (a coluna
          <i>Usuario logado</i> em Maquinas). Quem nao estiver nesta lista nao
          sustenta sessao, mesmo numa maquina do AD. Maquina sem autorizacao
          nunca inicia. Para liberar uma maquina inteira, seja quem for o usuario
          logado, use <b>Liberar inicio</b> na linha dela.</div></div>
      <div class="acoes"><span class="cnt" id="contaOper"></span>
        <button class="bt verde" data-acao="oper-novo">Adicionar conta</button></div>
    </div>
    <div class="chips" id="faixaOper"></div>
    <div class="rolo curto"><table>
      <thead><tr><th>Conta do AD</th><th>Anotacao</th><th>Adicionada</th><th></th></tr></thead>
      <tbody id="opers"></tbody></table></div>
  </section>

  <section class="card" id="secHist">
    <div class="card-h">
      <div><div class="tit">Encerradas recentemente</div>
        <div class="desc">Ultimas sessoes finalizadas, com duracao e quem encerrou.
          O servidor envia as <b>100 mais recentes</b>: os filtros abaixo agem dentro dessa janela.</div></div>
      <div class="acoes"><span class="cnt" id="contaHist"></span></div>
    </div>
    <div class="filtros">
      <div class="busca">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
          stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
        <input id="buscaH" type="search" placeholder="Maquina, usuario, ID ou IP..."
          autocomplete="off" spellcheck="false">
      </div>
      <div class="abas" id="segPor">
        <button data-acao="h-por" data-v="todos">Todas</button>
        <button data-acao="h-por" data-v="normal">Normais</button>
        <button data-acao="h-por" data-v="painel">Pelo painel</button>
      </div>
      <select id="selTipo" aria-label="Tipo de sessao"></select>
      <select id="selPeriodo" aria-label="Periodo">
        <option value="todos">Periodo: tudo que veio</option>
        <option value="1">Ultimas 24 horas</option>
        <option value="7">Ultimos 7 dias</option>
        <option value="30">Ultimos 30 dias</option>
      </select>
    </div>
    <div class="chips" id="chipsH"></div>
    <div class="rolo curto"><table>
      <thead><tr><th>Quem acessou</th><th>Maquina acessada</th><th>Tipo</th><th>IP</th>
      <th>Inicio</th><th>Fim</th><th>Duracao</th><th>Encerrada por</th></tr></thead>
      <tbody id="hist"></tbody></table></div>
  </section>

  <section class="card" id="secInst">
    <div class="card-h">
      <div><div class="tit">Instaladores</div>
        <div class="desc">Arquivos da pasta <b>install</b> do servidor, os mesmos da pagina
          <b><span id="urlInstall"></span></b>. Para publicar uma versao nova, troque os
          arquivos nessa pasta. Use <b>Copiar link</b> para mandar o download a um cliente.</div></div>
      <div class="acoes"><span class="cnt" id="contaInst"></span>
        <button class="bt" data-acao="inst-link" data-url="">Copiar link da pagina</button>
        <button class="bt" data-acao="inst-recarregar">Atualizar</button></div>
    </div>
    <div class="rolo curto"><table>
      <thead><tr><th>Arquivo</th><th>Plataforma</th><th>Tamanho</th><th>Publicado</th><th></th></tr></thead>
      <tbody id="inst"><tr><td colspan="5" class="vazio">Carregando...</td></tr></tbody></table></div>
  </section>

</main>

<div id="modal" class="modal" hidden><div class="modal-c" id="modalC"></div></div>

<script>
/* Base do painel: vazia na raiz do dominio e com o prefixo quando atras de um hub
   que tira o prefixo antes de repassar. Tirada
   do proprio endereco da pagina: o servidor nao precisa saber do hub. */
const BASE = location.pathname.replace(/[/](ativar[/]?)?$/, '');
const $ = s => document.getElementById(s);
let USUARIO = null;   // quem entrou (vem de /api/sessions)

let DADOS = null;
let F = {q:'', status:'todos', autz:'todos', site:''};
let AGRUP = 'site';
const ABERTOS = new Set();
let PAG = 1;
const POR_PAG = 50;
// filtros do historico, independentes dos filtros de maquinas
let FH = {q:'', tipo:'', por:'todos', periodo:'todos'};
const TETO = 300;          // teto de linhas pintadas de uma vez

/* ============================================================ MODULO: Tema
   Escolha explicita fica no localStorage e vence a preferencia do sistema.
   Sem escolha, segue o sistema (o CSS ja cobre isso via prefers-color-scheme). */
const TEMA_CHAVE = 'topdesk-tema';
function temaAtual(){
  try{ return localStorage.getItem(TEMA_CHAVE) || ''; }catch(e){ return ''; }
}
function temaEfetivo(){
  const t = temaAtual();
  if(t) return t;
  return matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}
function aplicarTema(t){
  if(t) document.documentElement.dataset.tema = t;
  else delete document.documentElement.dataset.tema;
  try{ if(t) localStorage.setItem(TEMA_CHAVE, t); else localStorage.removeItem(TEMA_CHAVE); }catch(e){}
}
function alternarTema(){ aplicarTema(temaEfetivo()==='dark' ? 'light' : 'dark'); }
aplicarTema(temaAtual());

/* ========================================================= MODULO: Sidebar */
const LAT_CHAVE = 'topdesk-lat';
function aplicarLat(v){
  if(v==='min') document.documentElement.dataset.lat = 'min';
  else delete document.documentElement.dataset.lat;
  try{ if(v==='min') localStorage.setItem(LAT_CHAVE,'min'); else localStorage.removeItem(LAT_CHAVE); }catch(e){}
}
try{ aplicarLat(localStorage.getItem(LAT_CHAVE)); }catch(e){}

const SECOES = [['secAtivas','Conectados'],['secMaquinas','Maquinas'],
                ['secTokens','Tokens'],['secOper','Operadores'],
                ['secHist','Historico'],['secInst','Instaladores']];
function marcarSecao(){
  const limite = 140;
  let ativa = SECOES[0][0];
  for(const [id] of SECOES){
    const el = $(id);
    if(el && el.getBoundingClientRect().top <= limite) ativa = id;
  }
  // no fim da pagina a ultima secao (curta) nunca chega ao topo: marca ela
  if(innerHeight + scrollY >= document.documentElement.scrollHeight - 4)
    ativa = SECOES[SECOES.length-1][0];
  document.querySelectorAll('.item').forEach(b =>
    b.classList.toggle('ativo', b.dataset.sec === ativa));
  const rot = (SECOES.find(s => s[0]===ativa) || SECOES[1])[1];
  $('trilhaSec').textContent = rot;
}
addEventListener('scroll', marcarSecao, {passive:true});

/* ==================================================== utilitarios de texto */
const esc = s => (s??'').toString().replace(/[<>&"]/g,
  c => ({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[c]));
const hora = s => s ? new Date(s).toLocaleString('pt-BR') : '--';

function dur(a,b){
  if(!a) return '--';
  const ms=(b?new Date(b):new Date())-new Date(a);
  if(ms<0) return '--';
  const s=Math.floor(ms/1000), h=Math.floor(s/3600), m=Math.floor(s%3600/60);
  return h ? h+'h '+m+'min' : (m ? m+'min' : s+'s');
}
function ver(v){
  if(v==null||v==='') return '';
  const s=String(v);
  if(s.includes('.')) return s;
  const n=parseInt(s,10); if(!n||isNaN(n)) return s;
  // hbb_common/src/lib.rs:270 -> maior*1000000 + menor*1000 + correcao*10
  const p10=n%1000, sub=p10%10;
  return Math.floor(n/1000000)+'.'+Math.floor(n/1000)%1000+'.'+Math.floor(p10/10)+(sub?'-'+sub:'');
}
function diasAte(iso){ return Math.ceil((new Date(iso)-new Date())/86400000); }

// bvapp-00001 -> bvapp | amp0002 -> amp | bitar0006 -> bitar
function prefixo(h){
  if(!h) return '(sem nome)';
  const m = h.toLowerCase().match(/^([a-z]+)/);
  return m ? m[1] : h.toLowerCase();
}
function grupoDe(x){
  if(AGRUP==='dominio') return x.autz==='ad' ? (x.autz_detalhe||'(dominio ?)') : '(fora do AD)';
  return prefixo(x.hostname);
}

/* ================================================================ filtragem */
function passaFiltro(x){
  if(F.status==='online'     && !x.online) return false;
  if(F.status==='offline'    &&  x.online) return false;
  if(F.status==='bloqueadas' && !(x.bloqueado || x.bloq_saida)) return false;

  if(F.autz==='vencendo'){
    if(x.autz!=='licenciada' || diasAte(x.autz_detalhe)>7) return false;
  } else if(F.autz==='nautz'){
    // mesmo conjunto que o KPI e a faixa de modo contam: expirada tambem entra
    if(x.autorizada) return false;
  } else if(F.autz!=='todos' && x.autz!==F.autz) return false;

  if(F.site && grupoDe(x)!==F.site) return false;

  if(F.q){
    const alvo = ((x.hostname||'')+' '+(x.usuario||'')+' '+(x.id||'')+' '+(x.so||'')).toLowerCase();
    if(!alvo.includes(F.q)) return false;
  }
  return true;
}
const temFiltro = () => F.q || F.status!=='todos' || F.autz!=='todos' || F.site;

/* ================================================================== celulas */
function celEstado(x){
  const [cls,txt] = x.bloqueado ? ['dang','bloqueada']
                  : x.bloq_saida ? ['warn','saida bloq.']
                  : x.online ? ['ok','online'] : ['off','offline'];
  return '<td><div class="est"><i class="d '+cls+'"></i>'+txt+'</div></td>';
}
function celMaquina(x){
  const bits = [];
  if(x.so) bits.push(esc(x.so));
  bits.push('<span class="mono">'+esc(x.id)+'</span>');
  const v = ver(x.versao); if(v) bits.push('v'+esc(v));
  return '<td><div class="nome">'+esc(x.hostname||x.id||'--')+'</div>'
       + '<div class="meta">'+bits.join('<i>&middot;</i>')+'</div></td>';
}
function celAutz(x){
  if(x.autz==='ad')
    return '<td><span class="badge ok">AD</span> <span class="meta" style="display:inline">'
         + esc(x.autz_detalhe||'')+'</span></td>';
  if(x.autz==='licenciada'){
    const d = diasAte(x.autz_detalhe);
    return '<td><span class="badge '+(d<=7?'warn':'ok')+'">'+d+' dia(s)</span>'
         + '<div class="meta">ate '+hora(x.autz_detalhe)+'</div></td>';
  }
  if(x.autz==='expirada')
    return '<td><span class="badge ruim">expirada</span>'
         + '<div class="meta">em '+hora(x.autz_detalhe)+'</div></td>';
  return '<td><span class="badge ruim">sem autorizacao</span></td>';
}
// Por que esta maquina nao inicia, quando o toggle manual esta liberado.
const ROT_INI = {operador:'conta sem permissao', sem:'sem autorizacao',
                 expirada:'licenca vencida'};
function celToggle(x, dir){
  const bloq = dir==='entrada' ? x.bloqueado : x.bloq_saida;
  const rot  = dir==='entrada' ? 'recebe conexoes' : 'inicia conexoes';
  const tit  = bloq ? 'Bloqueada: nao '+rot+'. Clique para liberar.'
                    : 'Liberada: '+rot+'. Clique para bloquear.';
  // O toggle continua sendo o bloqueio MANUAL. A legenda embaixo dele diz
  // quando a maquina nao inicia por outro motivo (lista de operadores,
  // falta de autorizacao) ou quando esta liberada por excecao de maquina.
  let extra = '', regra = false, titulo = tit;
  if(dir==='saida' && !bloq){
    if(!x.pode_iniciar){
      regra = true;
      const mot = ROT_INI[x.iniciar_motivo]||'nao inicia';
      extra = '<div class="meta ruim">'+esc(mot)+'</div>';
      titulo = 'Nao inicia: '+mot+'. Este botao controla so o bloqueio manual.';
    } else if(x.autz_saida)
      extra = '<div class="meta">maquina liberada</div>';
  }
  return '<td><button class="sw '+(bloq?'off':'on')+(regra?' regra':'')
       + '" data-acao="alternar" data-id="'+esc(x.id)
       + '" data-dir="'+dir+'" data-bloq="'+(bloq?'0':'1')+'" title="'+esc(titulo)
       + '" aria-label="'+esc(titulo)+'"></button>'+extra+'</td>';
}
function celAcao(x){
  const bts = [];
  if(x.autz!=='ad')
    bts.push('<button class="bt roxo" data-acao="licenciar" data-id="'+esc(x.id)
      + '" data-host="'+esc(x.hostname||'')+'">'
      + (x.autz==='licenciada' ? 'Renovar' : 'Liberar por...')+'</button>');
  bts.push('<button class="bt '+(x.autz_saida?'fantasma':'')+'" data-acao="autz-saida"'
    + ' data-id="'+esc(x.id)+'" data-host="'+esc(x.hostname||'')
    + '" data-v="'+(x.autz_saida?'0':'1')+'" title="'
    + (x.autz_saida ? 'Esta maquina deixa de iniciar por excecao; volta a valer a conta logada'
                    : 'Permite iniciar nesta maquina seja quem for o usuario logado')
    + '">'+(x.autz_saida?'Tirar inicio':'Liberar inicio')+'</button>');
  // so oferecemos apagar em maquina parada: a viva volta no proximo heartbeat
  if(!x.online)
    bts.push('<button class="bt fantasma" data-acao="apagar" data-id="'+esc(x.id)
      + '" data-host="'+esc(x.hostname||'')
      + '" title="Remover este registro do painel">Apagar</button>');
  return '<td class="nowrap">'+bts.join(' ')+'</td>';
}
function linhaMaquina(x){
  return '<tr>'+celEstado(x)+celMaquina(x)
       + '<td>'+esc(x.usuario||'--')+'</td>'+celAutz(x)
       + celToggle(x,'entrada')+celToggle(x,'saida')
       + '<td class="nowrap sub">'+hora(x.visto_em)+'</td>'+celAcao(x)+'</tr>';
}

/* ================================================================== pintura */
function pintarKpis(ds){
  const n = f => ds.filter(f).length;
  const itens = [
    ['todos',      'Total',            ds.length,                       'status'],
    ['online',     'Online',           n(x=>x.online),                  'status'],
    ['offline',    'Offline',          n(x=>!x.online),                 'status'],
    ['bloqueadas', 'Bloqueadas',       n(x=>x.bloqueado||x.bloq_saida), 'status'],
    ['nautz',      'Sem autorizacao',  n(x=>!x.autorizada),             'autz'],
  ];
  $('kpis').innerHTML = itens.map(([v,rot,qt,campo]) => {
    const sel = campo==='status' ? F.status===v : F.autz===v;
    return '<button class="kpi'+(sel?' sel':'')+'" data-acao="kpi" data-campo="'+campo
         + '" data-v="'+v+'"><b>'+qt+'</b> '+rot+'</button>';
  }).join('');
}
const ROT_AUTZ = {ad:'no AD', licenciada:'licenciada', vencendo:'vence em 7 dias',
  expirada:'expirada', sem:'nunca autorizada', nautz:'sem autorizacao'};
function pintarChips(){
  const cs = [];
  if(F.q)                cs.push(['q','busca','"'+esc(F.q)+'"']);
  if(F.status!=='todos') cs.push(['status','status',esc(F.status)]);
  if(F.autz!=='todos')   cs.push(['autz','autorizacao',esc(ROT_AUTZ[F.autz]||F.autz)]);
  if(F.site)             cs.push(['site',AGRUP==='dominio'?'dominio':'site',esc(F.site)]);
  $('chips').innerHTML = cs.length
    ? cs.map(([k,rot,val]) => '<span class="chip"><span>'+rot+':</span> '+val
        + '<button data-acao="chip-x" data-k="'+k+'" title="Remover" aria-label="Remover">&times;</button></span>').join('')
      + '<span class="chip limpar" data-acao="chip-limpar">limpar tudo</span>'
    : '';
  $('voltar').hidden = !cs.length;
}
function pintarSelSite(ds){
  const sel = $('selSite');
  const gs = [...new Set(ds.map(grupoDe))].sort();
  const rot = AGRUP==='dominio' ? 'Dominio' : 'Site';
  const assinatura = rot+'|'+gs.join(',');
  if(sel.dataset.assinatura !== assinatura){
    sel.innerHTML = '<option value="">'+rot+': todos</option>'
      + gs.map(g=>'<option value="'+esc(g)+'">'+esc(g)+'</option>').join('');
    sel.dataset.assinatura = assinatura;
  }
  sel.value = F.site;
}
function pintarMaquinas(){
  const ds = DADOS.dispositivos;
  pintarKpis(ds); pintarChips(); pintarSelSite(ds);
  $('selAutz').value = F.autz;
  [...$('segStatus').children].forEach(b => b.classList.toggle('sel', b.dataset.v===F.status));
  [...$('segAgrup').children].forEach(b => b.classList.toggle('sel', b.dataset.v===AGRUP));

  const lista = ds.filter(passaFiltro);
  $('contaMaq').textContent = lista.length===ds.length
    ? ds.length+' maquina(s)'
    : lista.length+' de '+ds.length+' maquina(s)';

  const corpo = $('disp'), rodape = $('pag');
  if(!lista.length){
    corpo.innerHTML = '<tr><td colspan="8" class="vazio">'
      + (temFiltro() ? 'Nenhuma maquina corresponde aos filtros.' : 'Nenhuma maquina reportou ainda.')
      + '</td></tr>';
    rodape.innerHTML = ''; return;
  }

  /* --- modo lista: paginado --- */
  if(AGRUP==='nenhum'){
    const paginas = Math.max(1, Math.ceil(lista.length/POR_PAG));
    if(PAG>paginas) PAG = paginas;
    const ini = (PAG-1)*POR_PAG;
    corpo.innerHTML = lista.slice(ini, ini+POR_PAG).map(linhaMaquina).join('');
    rodape.innerHTML = 'Mostrando '+(ini+1)+'&ndash;'+Math.min(ini+POR_PAG,lista.length)
      + ' de '+lista.length
      + '<span class="dir"><button class="bt fantasma" data-acao="pag" data-v="-1"'
      + (PAG<=1?' disabled':'')+'>Anterior</button>'
      + '<span>'+PAG+' / '+paginas+'</span>'
      + '<button class="bt fantasma" data-acao="pag" data-v="1"'
      + (PAG>=paginas?' disabled':'')+'>Proxima</button></span>';
    return;
  }

  /* --- modo agrupado --- */
  const grupos = new Map();
  lista.forEach(x => {
    const g = grupoDe(x);
    if(!grupos.has(g)) grupos.set(g, []);
    grupos.get(g).push(x);
  });
  const nomes = [...grupos.keys()].sort();
  // com filtro ativo o usuario quer ver o resultado, nao cacar grupo fechado
  const abreTudo = temFiltro() && lista.length<=TETO;

  let pintadas = 0, cortou = false;
  const html = nomes.map(g => {
    const itens = grupos.get(g);
    const on  = itens.filter(x=>x.online).length;
    const off = itens.length-on;
    const sem = itens.filter(x=>!x.autorizada).length;
    const blo = itens.filter(x=>x.bloqueado||x.bloq_saida).length;
    const aberto = abreTudo || ABERTOS.has(g);

    let linhas = '';
    if(aberto){
      const cabe = Math.max(0, TETO-pintadas);
      const mostra = itens.slice(0, cabe);
      pintadas += mostra.length;
      if(mostra.length<itens.length) cortou = true;
      linhas = mostra.map(linhaMaquina).join('');
      if(mostra.length<itens.length)
        linhas += '<tr><td colspan="8" class="vazio">'
          + (itens.length-mostra.length)+' linha(s) ocultas neste grupo. '
          + 'Feche outros grupos ou use os filtros.</td></tr>';
    }
    return '<tr class="gh'+(aberto?' aberto':'')+'" data-acao="grupo" data-g="'+esc(g)+'">'
      + '<td colspan="8"><span class="caret">&#9656;</span>'
      + '<span class="gnome">'+esc(g.toUpperCase())+'</span>'
      + '<span class="gcnt">'+on+' online</span>'
      + '<span class="gcnt">'+off+' offline</span>'
      + (blo?'<span class="gcnt ruim">'+blo+' bloqueada(s)</span>':'')
      + (sem?'<span class="gcnt ruim">'+sem+' sem autorizacao</span>':'')
      + '</td></tr>' + linhas;
  }).join('');

  corpo.innerHTML = html;
  const todosAbertos = nomes.every(g => abreTudo || ABERTOS.has(g));
  rodape.innerHTML = nomes.length+' grupo(s) &middot; '+lista.length+' maquina(s)'
    + (cortou ? ' &middot; teto de '+TETO+' linhas atingido' : '')
    + '<span class="dir"><button class="bt fantasma" data-acao="grupos-todos" data-v="'
    + (todosAbertos?'0':'1')+'">'+(todosAbertos?'Fechar todos':'Abrir todos')+'</button></span>';
}

// usado pelas sessoes ativas e pelo historico
function rotuloPar(id,host,user,fb){
  const n = host || fb;
  const sec = [];
  if(user) sec.push(esc(user));
  if(n) sec.push('<span class="mono">'+esc(id)+'</span>');
  return '<div class="nome">'+(n?esc(n):'<span class="mono">'+esc(id)+'</span>')+'</div>'
    + (sec.length?'<div class="meta">'+sec.join('<i>&middot;</i>')+'</div>':'');
}

/* ============================================ MODULO: filtros do historico */
// rotulos curtos de proposito: os longos alargavam a coluna e empurravam
// "Encerrada por" para fora da tabela. O valor cru fica no title da celula.
const ROT_TIPO = {remote:'Area de trabalho', file_transfer:'Arquivos',
  port_forward:'Tunel de porta', view_camera:'Camera', terminal:'Terminal'};
const rotTipo = t => ROT_TIPO[t] || t || '--';

function passaHist(x){
  if(FH.por==='painel' && x.encerrada_por!=='painel') return false;
  if(FH.por==='normal' && x.encerrada_por==='painel') return false;
  if(FH.tipo && (x.tipo||'') !== FH.tipo) return false;
  if(FH.periodo!=='todos'){
    const corte = Date.now() - parseInt(FH.periodo,10)*86400000;
    if(!x.fim || new Date(x.fim).getTime() < corte) return false;
  }
  if(FH.q){
    const alvo = [x.peer_hostname,x.peer_usuario,x.peer_id,x.peer_nome,
                  x.alvo_hostname,x.alvo_usuario,x.alvo_id,x.ip,rotTipo(x.tipo)]
                 .filter(Boolean).join(' ').toLowerCase();
    if(!alvo.includes(FH.q)) return false;
  }
  return true;
}
const temFiltroH = () => FH.q || FH.tipo || FH.por!=='todos' || FH.periodo!=='todos';

function pintarHist(){
  const todas = DADOS.historico;

  // o select de tipo sai dos dados, nao de uma lista fixa: se o cliente passar
  // a emitir um tipo novo, ele aparece sozinho
  const tipos = [...new Set(todas.map(x=>x.tipo).filter(Boolean))].sort();
  const sel = $('selTipo'), assinatura = tipos.join(',');
  if(sel.dataset.assinatura !== assinatura){
    sel.innerHTML = '<option value="">Tipo: todos</option>'
      + tipos.map(t=>'<option value="'+esc(t)+'">'+esc(rotTipo(t))+'</option>').join('');
    sel.dataset.assinatura = assinatura;
  }
  sel.value = FH.tipo;
  $('selPeriodo').value = FH.periodo;
  [...$('segPor').children].forEach(b => b.classList.toggle('sel', b.dataset.v===FH.por));

  const cs = [];
  if(FH.q)                 cs.push(['q','busca','"'+esc(FH.q)+'"']);
  if(FH.por!=='todos')     cs.push(['por','encerrada por',FH.por==='painel'?'painel':'normal']);
  if(FH.tipo)              cs.push(['tipo','tipo',esc(rotTipo(FH.tipo))]);
  if(FH.periodo!=='todos') cs.push(['periodo','periodo','ultimos '+FH.periodo+' dia(s)']);
  $('chipsH').innerHTML = cs.length
    ? cs.map(([k,rot,val]) => '<span class="chip"><span>'+rot+':</span> '+val
        + '<button data-acao="chipH-x" data-k="'+k+'" title="Remover" aria-label="Remover">&times;</button></span>').join('')
      + '<span class="chip limpar" data-acao="chipH-limpar">limpar tudo</span>'
    : '';

  const lista = todas.filter(passaHist);
  $('contaHist').textContent = lista.length===todas.length
    ? todas.length+' sessao(oes)'
    : lista.length+' de '+todas.length+' sessao(oes)';

  $('hist').innerHTML = lista.length ? lista.map(x =>
    '<tr><td>'+(x.peer_id?rotuloPar(x.peer_id,x.peer_hostname,x.peer_usuario,x.peer_nome):'--')+'</td>'
    + '<td>'+rotuloPar(x.alvo_id,x.alvo_hostname,x.alvo_usuario,null)+'</td>'
    + '<td class="sub" title="'+esc(x.tipo||'')+'">'+esc(rotTipo(x.tipo))+'</td>'
    + '<td class="mono">'+esc(x.ip||'--')+'</td>'
    + '<td class="nowrap sub">'+hora(x.inicio)+'</td><td class="nowrap sub">'+hora(x.fim)+'</td>'
    + '<td class="nowrap">'+dur(x.inicio,x.fim)+'</td>'
    + '<td>'+(x.encerrada_por==='painel'?'<span class="badge ruim">painel</span>'
        :'<span class="sub">normal</span>')+'</td></tr>').join('')
    : '<tr><td colspan="8" class="vazio">'
      + (temFiltroH() ? 'Nenhuma sessao corresponde aos filtros.' : 'Nada no historico ainda.')
      + '</td></tr>';
}

function pintarResto(){
  const d = DADOS;
  const bloq = new Set(d.dispositivos.filter(x=>x.bloqueado).map(x=>x.id));
  const nome = rotuloPar;

  $('contaAtivas').textContent = d.ativas.length+' sessao(oes)';
  $('ativas').innerHTML = d.ativas.length ? d.ativas.map(x =>
    '<tr><td><div class="est"><i class="d '+(x.peer_id?'ok':'warn')+'"></i>'
    + (x.peer_id?'ativa':'aguardando')+'</div></td>'
    + '<td>'+(x.peer_id ? nome(x.peer_id,x.peer_hostname,x.peer_usuario,x.peer_nome)
        + (x.peer_bloqueada?'<div class="meta" style="color:var(--warn)">bloqueio nao se aplica: ela e a origem</div>':'')
        : '<span class="sub">autenticando...</span>')+'</td>'
    + '<td>'+nome(x.alvo_id,x.alvo_hostname,x.alvo_usuario,null)
    + (bloq.has(x.alvo_id)?' <span class="badge ruim">suspensa</span>':'')+'</td>'
    + '<td class="sub">'+esc(x.tipo||'--')+'</td><td class="mono">'+esc(x.ip||'--')+'</td>'
    + '<td class="nowrap">'+hora(x.inicio)+'<div class="meta">'+dur(x.inicio)+'</div></td>'
    + '<td>'+(x.conn_id!=null
        ? '<button class="bt vermelho" data-acao="derrubar" data-id="'+esc(x.alvo_id)
          + '" data-conn="'+x.conn_id+'">Derrubar</button>' : '')+'</td></tr>').join('')
    : '<tr><td colspan="7" class="vazio">Nenhuma conexao ativa.</td></tr>';

  $('urlAtivar').textContent = location.origin+BASE+'/ativar';
  $('contaTk').textContent = d.tokens.filter(t=>!t.usado_em).length+' disponivel(is)';
  $('tokens').innerHTML = d.tokens.length ? d.tokens.map(t => {
    const usado = !!t.usado_em;
    const vencido = !usado && t.expira_resgate <= new Date().toISOString();
    const sit = usado
      ? '<span class="badge ok">usado por '+esc(t.usado_por)+'</span><div class="meta">'+hora(t.usado_em)+'</div>'
      : (vencido ? '<span class="badge ruim">resgate vencido</span>'
                 : '<span class="badge neutro">disponivel</span><div class="meta">ate '+hora(t.expira_resgate)+'</div>');
    return '<tr><td class="mono'+(usado?'':' nome')+'">'+esc(t.token)+'</td>'
      + '<td class="nowrap">'+t.dias+' dia(s)</td><td>'+esc(t.obs||'--')+'</td><td>'+sit+'</td>'
      + '<td class="nowrap sub">'+hora(t.criado)+'</td>'
      + '<td class="nowrap">'+(usado?''
        : '<button class="bt" data-acao="token-convite" data-token="'+esc(t.token)
          + '">Copiar convite</button> '
          + '<button class="bt fantasma" data-acao="token-apagar" data-token="'
          + esc(t.token)+'">Apagar</button>')+'</td></tr>';
  }).join('') : '<tr><td colspan="6" class="vazio">Nenhum codigo gerado ainda.</td></tr>';

  const ops = d.operadores || [];
  const libs = d.dispositivos.filter(x=>x.autz_saida);
  $('contaOper').textContent = ops.length+' conta(s)';
  $('opers').innerHTML = ops.length ? ops.map(o =>
    '<tr><td class="nome mono">'+esc(o.usuario)+'</td><td>'+esc(o.obs||'--')+'</td>'
    + '<td class="nowrap sub">'+hora(o.criado)+'</td>'
    + '<td class="nowrap"><button class="bt fantasma" data-acao="oper-apagar" data-usr="'
    + esc(o.usuario)+'">Remover</button></td></tr>').join('')
    : '<tr><td colspan="4" class="vazio">Nenhuma conta liberada. '
      + 'Enquanto esta lista estiver vazia e nenhuma maquina estiver liberada, '
      + 'a regra nao esta em vigor e todos continuam iniciando como antes.</td></tr>';
  $('faixaOper').innerHTML = d.lista_saida
    ? '<span class="badge ok">regra em vigor</span>'
      + '<span class="meta" style="display:inline">So estas contas iniciam acesso remoto'
      + (libs.length ? ', mais '+libs.length+' maquina(s) liberada(s)' : '')
      + '. Vale nos dois modos.</span>'
    : '<span class="badge neutro">regra desligada</span>'
      + '<span class="meta" style="display:inline">Lista vazia: entra em vigor na '
      + 'primeira conta adicionada.</span>';

  pintarHist();

  const semAutz = d.dispositivos.filter(x=>!x.autorizada).length;
  const fx = $('faixaModo');
  if(d.modo==='aplicando'){
    fx.className='faixa';
    fx.innerHTML='<div class="txt"><div class="tit">Modo APLICANDO</div>'
      +'<div class="sub">Maquinas sem autorizacao estao sendo bloqueadas. '+semAutz+' nesta situacao.</div></div>'
      +'<button class="bt" data-acao="modo" data-v="observando">Voltar a observar</button>';
  } else {
    fx.className='faixa alerta';
    fx.innerHTML='<div class="txt"><div class="tit">Modo OBSERVANDO</div>'
      +'<div class="sub">Nada esta sendo bloqueado por falta de autorizacao. '
      +semAutz+' maquina(s) seriam bloqueadas ao aplicar.</div>'
      +(d.lista_saida ? '<div class="meta">A lista de Operadores esta em vigor: '
        +'so as contas liberadas iniciam acesso, nos dois modos.</div>' : '')
      +'<div class="meta">'+(d.ad.length
        ? 'AD: '+d.ad.map(a=>esc(a.dominio)+' ('+a.total+')').join(' &middot; ')
        : 'Nenhuma maquina do AD importada ainda.')+'</div></div>'
      +'<button class="bt verde" data-acao="modo" data-v="aplicando">Aplicar de verdade</button>';
  }

  // header e menu lateral
  $('cabModo').textContent = 'modo '+(d.modo||'--');
  $('navAtivas').textContent = d.ativas.length || '';
  $('navMaq').textContent = d.dispositivos.length || '';
  $('navTk').textContent = d.tokens.filter(t=>!t.usado_em).length || '';
  $('navOper').textContent = (d.operadores || []).length || '';
  const sino = $('sinoQt');
  sino.textContent = semAutz;
  sino.hidden = !semAutz;
}

function pintar(){ if(!DADOS) return; pintarResto(); pintarMaquinas(); marcarSecao(); }

/* ====================================================================== rede */
async function buscar(){
  try{
    const r = await fetch(BASE+'/api/sessions', {credentials:'same-origin'});
    // Sessao expirou (ou o servidor reiniciou): volta para a tela de login.
    if(r.status === 401){ location.href = BASE+'/'; return; }
    if(!r.ok){ $('cabModo').textContent='erro '+r.status; return; }
    DADOS = await r.json();
    if(DADOS.usuario){ USUARIO = DADOS.usuario; pintarUsuario(); }
    pintar();
  }catch(e){ $('cabModo').textContent='sem conexao'; }
}
async function chamar(rota, corpo){
  const r = await fetch(BASE+'/api/painel/'+rota,
    {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body:JSON.stringify(corpo)});
  if(r.status === 401){ location.href = BASE+'/'; return null; }
  const j = await r.json().catch(()=>({}));
  if(!r.ok){ alert('Falhou: '+(j.error||r.status)); return null; }
  return j;
}

/* Copia texto. A Clipboard API so existe em origem segura, e o painel roda em
   HTTP puro - por isso a reserva com textarea + execCommand. */
async function copiar(txt){
  try{
    if(navigator.clipboard && isSecureContext){
      await navigator.clipboard.writeText(txt);
      return true;
    }
  }catch(e){}
  try{
    const ta = document.createElement('textarea');
    ta.value = txt;
    ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  }catch(e){ return false; }
}
function textoConvite(codigo){
  return 'Para liberar o DelexOne nesta maquina:'
    + '\\n\\n1) Abra no navegador: ' + location.origin + BASE + '/ativar'
    + '\\n2) Codigo de ativacao: ' + codigo
    + '\\n3) Informe o ID que aparece na tela inicial do DelexOne'
    + '\\n   (numero de 9 digitos, embaixo de "ID")';
}
async function copiarConvite(codigo, botao){
  const ok = await copiar(textoConvite(codigo));
  if(botao){
    const antes = botao.textContent;
    botao.textContent = ok ? 'Copiado' : 'Falhou';
    setTimeout(() => { botao.textContent = antes; }, 1600);
  }
}

/* =============================================================== instaladores */
/* A lista vem do container delexone-instalador (/install/lista/, JSON do
   autoindex do nginx), no mesmo dominio do painel. */
const URL_INSTALL = location.origin + '/install/';
function plataforma(n){
  const x = n.toLowerCase();
  if(x.endsWith('.exe')) return 'Windows (instalador .exe)';
  if(x.endsWith('.msi')) return 'Windows (pacote .msi, para GPO)';
  if(x.endsWith('.apk')) return x.includes('armv7') ? 'Android (aparelhos antigos, armv7)' : 'Android (aarch64)';
  if(x.endsWith('.dmg') || x.endsWith('.pkg')) return x.includes('aarch64') || x.includes('arm64') ? 'macOS (Apple Silicon)' : 'macOS (Intel)';
  return 'Outro';
}
function tamanho(b){
  if(b==null) return '--';
  if(b >= 1048576) return (b/1048576).toFixed(1).replace('.',',') + ' MB';
  return Math.max(1, Math.round(b/1024)) + ' KB';
}
async function carregarInstaladores(){
  const tb = $('inst');
  $('urlInstall').textContent = URL_INSTALL;
  document.querySelector('[data-acao="inst-link"]').dataset.url = URL_INSTALL;
  try{
    const r = await fetch('/install/lista/', {cache:'no-store'});
    if(!r.ok) throw new Error('HTTP ' + r.status);
    const itens = (await r.json()).filter(i => i.type === 'file' && !i.name.startsWith('.'));
    itens.sort((a,b) => new Date(b.mtime) - new Date(a.mtime));
    const inst = itens.filter(i => /[.](exe|msi|apk|dmg|pkg)$/i.test(i.name));
    $('contaInst').textContent = inst.length + ' arquivo(s)';
    $('navInst').textContent = inst.length || '';
    if(!itens.length){
      tb.innerHTML = '<tr><td colspan="5" class="vazio">Nenhum arquivo na pasta install do servidor.</td></tr>';
      return;
    }
    tb.innerHTML = itens.map(i => {
      const url = URL_INSTALL + encodeURIComponent(i.name);
      return '<tr><td><div class="nome mono">' + esc(i.name) + '</div></td>'
        + '<td>' + esc(plataforma(i.name)) + '</td>'
        + '<td class="nowrap">' + tamanho(i.size) + '</td>'
        + '<td class="nowrap">' + hora(i.mtime) + '</td>'
        + '<td class="nowrap"><a class="bt verde" href="' + esc(url) + '" download>Baixar</a> '
        + '<button class="bt fantasma" data-acao="inst-link" data-url="' + esc(url) + '">Copiar link</button></td></tr>';
    }).join('');
  }catch(e){
    $('contaInst').textContent = '';
    tb.innerHTML = '<tr><td colspan="5" class="vazio">Nao consegui ler a lista em /install/lista/ ('
      + esc(e.message) + '). Confira se o container delexone-instalador esta no ar e se o Nginx'
      + ' Proxy Manager encaminha /install para ele.</td></tr>';
  }
}

/* ===================================================================== modal */
function fecharModal(){ $('modal').hidden = true; $('modalC').innerHTML=''; }
function abrirModal(html){ $('modalC').innerHTML = html; $('modal').hidden = false; }
$('modal').addEventListener('click', ev => { if(ev.target.id==='modal') fecharModal(); });
document.addEventListener('keydown', ev => { if(ev.key==='Escape') fecharModal(); });

let ESCOLHA = null;
function modalPrazo(titulo, texto, comObs, aoEscolher){
  const prazos = (DADOS && DADOS.prazos) || [5,30,90,365];
  abrirModal('<h3>'+esc(titulo)+'</h3><p>'+texto+'</p>'
    + (comObs ? '<input id="mObs" placeholder="Anotacao (opcional) - cliente ou maquina" autocomplete="off">' : '')
    + '<div class="linha">'+prazos.map(p =>
        '<button class="bt" data-acao="prazo" data-v="'+p+'">'+p+' dias</button>').join('')+'</div>'
    + '<div class="fim"><button class="bt fantasma" data-acao="modal-x">Cancelar</button></div>');
  ESCOLHA = aoEscolher;
}
// Nome e iniciais de quem entrou, no topo.
function pintarUsuario(){
  if(!USUARIO) return;
  const nome = USUARIO.nome || USUARIO.email || '';
  const partes = nome.replace(/@.*/, '').split(/[ ._-]+/).filter(Boolean);
  const ini = ((partes[0]||'?')[0] + (partes.length > 1 ? partes[partes.length-1][0] : '')).toUpperCase();
  const av = document.querySelector('.usuario .avatar');
  if(av) av.textContent = ini;
  const rot = document.querySelector('.usuario .rot');
  if(rot && rot.firstChild) rot.firstChild.textContent = nome;
}
// "Meu Perfil": quem entrou (conta de acesso) e os fatos da sessao.
function modalSessao(){
  const d = DADOS || {};
  const u = USUARIO || {};
  const linha = (r,v) => '<div><span>'+r+'</span><b>'+v+'</b></div>';
  abrirModal('<h3>Sessao</h3>'
    + '<p>Voce entrou com a sua conta. O acesso depende da permissao Acesso Remoto.</p>'
    + '<div class="dados">'
    + linha('Nome', esc(u.nome||'--'))
    + linha('E-mail', esc(u.email||'--'))
    + linha('Sessao ate', esc(u.expira||'--'))
    + linha('Endereco', esc(location.origin+BASE))
    + linha('Modo', esc(d.modo||'--'))
    + linha('Maquinas', (d.dispositivos||[]).length)
    + linha('Sem autorizacao', (d.dispositivos||[]).filter(x=>!x.autorizada).length)
    + linha('Tema', temaAtual() ? esc(temaAtual()) : 'segue o sistema')
    + '</div>'
    + '<div class="fim"><button class="bt fantasma" data-acao="modal-x">Fechar</button></div>');
}

/* ==================================================================== acoes */
async function alternar(id, dir, bloquear){
  const txt = dir==='saida'
    ? (bloquear ? 'Impedir que a maquina '+id+' INICIE conexoes?\\n\\nAs sessoes em que ela e a origem serao cortadas.'
                : 'Permitir que a maquina '+id+' inicie conexoes de novo?')
    : (bloquear ? 'Impedir que a maquina '+id+' RECEBA conexoes?\\n\\nAs sessoes em andamento nela serao cortadas.'
                : 'Permitir que a maquina '+id+' receba conexoes de novo?');
  if(!confirm(txt)) return;
  const j = await chamar(dir==='saida'?'block-saida':'block', {id:id, bloqueado:bloquear});
  if(j && j.sessoes_cortadas) alert(j.sessoes_cortadas+' sessao(oes) marcada(s) para corte.');
  buscar();
}
function licenciar(id, host){
  modalPrazo('Liberar acesso', 'Por quanto tempo <b>'+esc(host||id)+'</b> pode usar o DelexOne?',
    false, async dias => {
      fecharModal();
      const j = await chamar('licenca', {id:id, dias:dias});
      if(!j) return;
      abrirModal('<h3>Liberada por '+j.dias+' dia(s)</h3>'
        + '<p>Vence em '+hora(j.expira)+'.</p>'
        + '<div class="codigo">'+esc(j.token)+'</div>'
        + '<div class="fim"><button class="bt verde" data-acao="modal-x">Fechar</button></div>');
      buscar();
    });
}
function novoToken(){
  modalPrazo('Gerar codigo de ativacao',
    'A pessoa informa o codigo em <b>'+esc(location.origin+BASE)+'/ativar</b> e libera a propria maquina.',
    true, async dias => {
      const obs = ($('mObs') && $('mObs').value) || '';
      const j = await chamar('token', {dias:dias, obs:obs});
      if(!j){ fecharModal(); return; }
      abrirModal('<h3>Codigo gerado</h3>'
        + '<p>Vale '+j.dias+' dia(s) de uso. A pessoa abre <b>'+esc(location.origin+BASE)
        + '/ativar</b> na maquina, cola o codigo e informa o ID que aparece na tela do DelexOne.</p>'
        + '<div class="codigo">'+esc(j.token)+'</div>'
        + '<div class="fim">'
        + '<button class="bt" data-acao="token-convite" data-token="'+esc(j.token)
        + '">Copiar convite</button>'
        + '<button class="bt verde" data-acao="modal-x">Fechar</button></div>');
      buscar();
    });
}
function novoOperador(){
  abrirModal('<h3>Adicionar conta do AD</h3>'
    + '<p>Conta que pode <b>iniciar</b> acesso remoto. Pode informar so a conta, '
    + 'com dominio na frente ou com @dominio &mdash; o painel guarda so a conta.</p>'
    + '<input id="mUsr" placeholder="conta do AD (ex.: joao.silva)" autocomplete="off" spellcheck="false">'
    + '<input id="mObs" placeholder="Anotacao (opcional) - nome da pessoa ou setor" autocomplete="off">'
    + '<div class="fim"><button class="bt fantasma" data-acao="modal-x">Cancelar</button>'
    + '<button class="bt verde" data-acao="oper-salvar">Adicionar</button></div>');
  const el = $('mUsr'); if(el) el.focus();
}
async function salvarOperador(){
  const usr = ($('mUsr') && $('mUsr').value || '').trim();
  const obs = ($('mObs') && $('mObs').value) || '';
  if(!usr){ alert('Informe a conta do AD.'); return; }
  const j = await chamar('operador', {usuario:usr, obs:obs});
  fecharModal();
  if(j) buscar();
}
async function liberarInicio(id, host, liberar){
  const msg = liberar
    ? 'Liberar "'+(host||id)+'" para INICIAR conexoes seja quem for o usuario logado?'
      + '\\n\\nUse isso em maquina sem usuario interativo. Nas outras, prefira liberar a conta do AD.'
    : 'Tirar a liberacao de inicio de "'+(host||id)+'"?'
      + '\\n\\nEla volta a depender da conta do AD que estiver logada.';
  if(!confirm(msg)) return;
  await chamar('autz-saida', {id:id, liberar:liberar});
  buscar();
}
async function trocarModo(m){
  const msg = m==='aplicando'
    ? 'Ligar o modo APLICANDO?\\n\\nMaquinas sem autorizacao (fora do AD e sem licenca valida) passam a ser bloqueadas de verdade.'
    : 'Voltar para o modo OBSERVANDO?\\n\\nNinguem sera bloqueado por falta de autorizacao. Suspensoes manuais continuam valendo.';
  if(!confirm(msg)) return;
  await chamar('modo', {modo:m});
  buscar();
}

/* =============================================================== delegacao */
document.addEventListener('click', async ev => {
  const el = ev.target.closest('[data-acao]');
  if(!el) return;
  const d = el.dataset;
  switch(d.acao){
    /* --- casca --- */
    case 'tema': alternarTema(); break;
    case 'lat':  aplicarLat(document.documentElement.dataset.lat==='min' ? '' : 'min'); break;
    case 'ir':
      { const s = $(d.sec); if(s) s.scrollIntoView({behavior:'smooth', block:'start'}); }
      break;
    case 'perfil': modalSessao(); break;
    case 'inst-recarregar': carregarInstaladores(); break;
    case 'inst-link':
      copiar(d.url || URL_INSTALL).then(ok => {
        const antes = el.textContent;
        el.textContent = ok ? 'Copiado' : 'Falhou';
        setTimeout(() => { el.textContent = antes; }, 1600);
      });
      break;
    case 'sino':
      F.autz = (F.autz==='nautz' ? 'todos' : 'nautz'); PAG=1; pintarMaquinas();
      $('secMaquinas').scrollIntoView({behavior:'smooth', block:'start'});
      break;
    case 'sair':
      if(confirm('Sair do painel?'))
        fetch(BASE+'/sair', {method:'POST', credentials:'same-origin'})
          .finally(() => { location.href = BASE+'/'; });
      break;
    /* --- filtros e agrupamento (logica inalterada) --- */
    case 'grupo':
      if(ABERTOS.has(d.g)) ABERTOS.delete(d.g); else ABERTOS.add(d.g);
      pintarMaquinas(); break;
    case 'grupos-todos':
      if(d.v==='1') DADOS.dispositivos.filter(passaFiltro).forEach(x=>ABERTOS.add(grupoDe(x)));
      else ABERTOS.clear();
      pintarMaquinas(); break;
    case 'f-status': F.status = d.v; PAG=1; pintarMaquinas(); break;
    case 'agrup':    AGRUP = d.v; F.site=''; ABERTOS.clear(); PAG=1; pintarMaquinas(); break;
    case 'kpi':
      if(d.campo==='status') F.status = (F.status===d.v?'todos':d.v);
      else F.autz = (F.autz===d.v?'todos':d.v);
      PAG=1; pintarMaquinas(); break;
    case 'chip-x':
      if(d.k==='q'){ F.q=''; $('busca').value=''; }
      else if(d.k==='site') F.site='';
      else F[d.k]='todos';
      PAG=1; pintarMaquinas(); break;
    case 'chip-limpar':
      F = {q:'', status:'todos', autz:'todos', site:''};
      $('busca').value=''; PAG=1; pintarMaquinas(); break;
    case 'pag': PAG = Math.max(1, PAG+parseInt(d.v,10)); pintarMaquinas(); break;
    /* --- filtros do historico --- */
    case 'h-por': FH.por = d.v; pintarHist(); break;
    case 'chipH-x':
      if(d.k==='q'){ FH.q=''; $('buscaH').value=''; }
      else if(d.k==='tipo') FH.tipo='';
      else if(d.k==='periodo') FH.periodo='todos';
      else FH.por='todos';
      pintarHist(); break;
    case 'chipH-limpar':
      FH = {q:'', tipo:'', por:'todos', periodo:'todos'};
      $('buscaH').value=''; pintarHist(); break;
    /* --- acoes de dados --- */
    case 'alternar':  alternar(d.id, d.dir, d.bloq==='1'); break;
    case 'licenciar': licenciar(d.id, d.host); break;
    case 'derrubar':
      if(confirm('Derrubar a sessao '+d.conn+' da maquina '+d.id+'?')){
        await chamar('kill',{id:d.id, conn_id:parseInt(d.conn,10)}); buscar();
      } break;
    case 'token-novo': novoToken(); break;
    case 'oper-novo': novoOperador(); break;
    case 'oper-salvar': salvarOperador(); break;
    case 'oper-apagar':
      if(confirm('Remover a conta "'+d.usr+'" de quem pode iniciar acesso?'
          + '\\n\\nAs sessoes abertas por ela caem no proximo heartbeat.')){
        await chamar('operador-remover',{usuario:d.usr}); buscar();
      } break;
    case 'autz-saida': liberarInicio(d.id, d.host, d.v==='1'); break;
    case 'token-convite': copiarConvite(d.token, el); break;
    case 'apagar':
      if(confirm('Apagar o registro de "'+(d.host||d.id)+'" (ID '+d.id+')?'
          + '\\n\\nUse isso para limpar ID antigo de maquina reinstalada.'
          + '\\nSe a maquina ainda estiver ativa, ela volta a aparecer no proximo contato.'
          + '\\nO historico de sessoes nao e apagado.')){
        await chamar('apagar',{id:d.id}); buscar();
      } break;
    case 'token-apagar':
      if(confirm('Apagar este codigo? So funciona se ainda nao foi usado.')){
        await chamar('token-apagar',{token:d.token}); buscar();
      } break;
    case 'modo': trocarModo(d.v); break;
    case 'prazo': if(ESCOLHA) ESCOLHA(parseInt(d.v,10)); break;
    case 'modal-x': fecharModal(); break;
  }
});

/* ==================================================================== entrada */
let tBusca = null;
$('busca').addEventListener('input', ev => {
  clearTimeout(tBusca);
  const v = ev.target.value.toLowerCase().trim();
  tBusca = setTimeout(() => { F.q = v; PAG=1; pintarMaquinas(); }, 120);
});
$('selAutz').addEventListener('change', ev => { F.autz = ev.target.value; PAG=1; pintarMaquinas(); });
$('selSite').addEventListener('change', ev => { F.site = ev.target.value; PAG=1; pintarMaquinas(); });

let tBuscaH = null;
$('buscaH').addEventListener('input', ev => {
  clearTimeout(tBuscaH);
  const v = ev.target.value.toLowerCase().trim();
  tBuscaH = setTimeout(() => { FH.q = v; pintarHist(); }, 120);
});
$('selTipo').addEventListener('change', ev => { FH.tipo = ev.target.value; pintarHist(); });
$('selPeriodo').addEventListener('change', ev => { FH.periodo = ev.target.value; pintarHist(); });

marcarSecao();
buscar(); setInterval(buscar, 5000);
carregarInstaladores(); setInterval(carregarInstaladores, 60000);
</script></body></html>"""


ATIVAR = """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ativar DelexOne</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 400 400'%3E%3Crect width='400' height='400' rx='88' fill='%230F1312'/%3E%3Cg transform='translate(60 64) scale(.7)'%3E%3Crect x='40' y='62' width='320' height='220' rx='30' fill='none' stroke='%23F2F4F3' stroke-width='26'/%3E%3Cpath d='M200 282V330M128 340H272' stroke='%23F2F4F3' stroke-width='26' stroke-linecap='round' fill='none'/%3E%3Cpath d='M141.3 159.5A60 60 0 0 1 255.6 149.5' fill='none' stroke='%2339E15A' stroke-width='22' stroke-linecap='round'/%3E%3Cpolygon points='277.9,140.5 266.9,177.3 233.4,158.5' fill='%2339E15A'/%3E%3Cpath d='M258.7 184.5A60 60 0 0 1 144.4 194.5' fill='none' stroke='%2339E15A' stroke-width='22' stroke-linecap='round'/%3E%3Cpolygon points='122.1,203.5 133.1,166.7 166.6,185.5' fill='%2339E15A'/%3E%3C/g%3E%3C/svg%3E">
<meta name="theme-color" content="#0F1312">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Montserrat:ital,wght@0,400;0,500;0,600;0,700;1,800&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<style>
:root{color-scheme:light;--bg:#EEF2F0;--card:#F8FAF9;--fg:#0F1312;--mut:rgba(15,19,18,.66);
--bd:rgba(15,19,18,.16);--bd2:rgba(15,19,18,.4);--ac:#39E15A;--ok:#3F7D4E;--dang:#B83A2E;--dang-bg:rgba(184,58,46,.08)}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0F1312;--card:#161B19;--fg:#EEF2F0;
--mut:rgba(242,244,243,.66);--bd:rgba(242,244,243,.14);--bd2:rgba(242,244,243,.38);--ok:#7DBE8C;--dang:#F0786C;--dang-bg:rgba(240,120,108,.12)}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
background:var(--bg);color:var(--fg);font:14px/1.6 "JetBrains Mono","Courier New",monospace;-webkit-font-smoothing:antialiased}
.selo{display:flex;align-items:center;gap:10px;margin:0 0 22px;font-size:11px;font-weight:500;
letter-spacing:.14em;text-transform:uppercase;color:var(--mut)}
.selo svg{width:30px;height:30px;color:var(--fg);flex:none}
h1{margin:0 0 6px;font:800 italic 32px/1.1 "Montserrat",Arial,sans-serif;letter-spacing:-.01em}
h1 em{font-style:italic;color:var(--ac)}
.cx{width:100%;max-width:460px;border:1px solid var(--bd);border-top:3px solid var(--ac);background:var(--card);padding:30px}
p.sub{color:var(--mut);font-size:13px;margin:0 0 22px}
label{display:block;font-size:11px;font-weight:500;letter-spacing:.14em;text-transform:uppercase;color:var(--mut);margin:16px 0 6px}
input{width:100%;padding:11px 13px;border:1px solid var(--bd2);background:var(--bg);color:var(--fg);font:inherit}
input:focus{outline:2px solid var(--ac);outline-offset:1px;border-color:var(--ac)}
button{margin-top:22px;width:100%;padding:13px;border:1px solid var(--fg);background:var(--fg);color:var(--bg);
font:inherit;font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;cursor:pointer;transition:.2s}
button:hover{background:var(--ac);border-color:var(--ac);color:#0F1312}
button:disabled{opacity:.6;cursor:default}
button:disabled:hover{background:var(--fg);border-color:var(--fg);color:var(--bg)}
.msg{margin-top:18px;padding:12px 14px;font-size:13px;display:none}
.msg.ok{display:block;border:1px solid var(--ok);border-left-width:3px;color:var(--ok)}
.msg.erro{display:block;border:1px solid var(--dang);border-left-width:3px;color:var(--dang)}
.dica{margin-top:20px;font-size:12px;color:var(--mut);border-top:1px solid var(--bd);padding-top:14px}
</style></head><body>
<div class="cx">
  <div class="selo"><svg viewBox="0 0 400 400" aria-hidden="true"><rect x="40" y="62" width="320" height="220" rx="30" fill="none" stroke="currentColor" stroke-width="26"/><path d="M200 282V330M128 340H272" stroke="currentColor" stroke-width="26" stroke-linecap="round" fill="none"/><path d="M141.3 159.5A60 60 0 0 1 255.6 149.5" fill="none" stroke="#39E15A" stroke-width="22" stroke-linecap="round"/><polygon points="277.9,140.5 266.9,177.3 233.4,158.5" fill="#39E15A"/><path d="M258.7 184.5A60 60 0 0 1 144.4 194.5" fill="none" stroke="#39E15A" stroke-width="22" stroke-linecap="round"/><polygon points="122.1,203.5 133.1,166.7 166.6,185.5" fill="#39E15A"/></svg><span>DelexOne</span></div>
  <h1>Ativar <em>DelexOne</em></h1>
  <p class="sub">Informe o codigo que voce recebeu e o ID da maquina.</p>
  <label for="tk">Codigo de ativacao</label>
  <input id="tk" autocomplete="off" spellcheck="false" placeholder="cole o codigo aqui">
  <label for="id">ID da maquina</label>
  <input id="id" autocomplete="off" inputmode="numeric" placeholder="ex.: 244 744 474">
  <button id="bt">Ativar</button>
  <div id="msg" class="msg"></div>
  <div class="dica">O ID aparece na tela inicial do DelexOne, abaixo do nome da maquina.
  Espacos podem ser digitados, sao ignorados.</div>
</div>
<script>
/* Base do painel: vazia na raiz do dominio e com o prefixo quando atras de um hub
   que tira o prefixo antes de repassar. Tirada
   do proprio endereco da pagina: o servidor nao precisa saber do hub. */
const BASE = location.pathname.replace(/[/](ativar[/]?)?$/, '');
const bt=document.getElementById("bt"), msg=document.getElementById("msg");
function mostrar(ok,txt){ msg.className="msg "+(ok?"ok":"erro"); msg.textContent=txt; }
bt.addEventListener("click", async ()=>{
  const tk=document.getElementById("tk").value.trim();
  const id=document.getElementById("id").value.replace(/[^0-9]/g,"");
  if(!tk||!id){ mostrar(false,"Preencha o codigo e o ID."); return; }
  bt.disabled=true; bt.textContent="Ativando...";
  try{
    const r=await fetch(BASE+"/api/ativar",{method:"POST",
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

    def ip_cliente(self):
        """IP real de quem pediu. Atras do proxy, client_address e o proxy:
        sem isto o limitador de tentativas juntaria todo mundo num balde so."""
        bruto = self.client_address[0] if self.client_address else ""
        if bruto and de_proxy_confiavel(bruto):
            encaminhado = self.headers.get("X-Forwarded-For", "")
            primeiro = encaminhado.split(",")[0].strip()
            if primeiro:
                return primeiro
        return bruto or "?"

    def veio_por_https(self):
        """So acredita no cabecalho se ele chegou DE um proxy confiavel."""
        if not EXIGIR_HTTPS:
            return True
        bruto = self.client_address[0] if self.client_address else ""
        if not de_proxy_confiavel(bruto):
            return False
        proto = self.headers.get("X-Forwarded-Proto", "").split(",")[0]
        return proto.strip().lower() == "https"

    def exigir_https(self, html=False):
        """Recusa a requisicao se nao veio por HTTPS. True = ja respondeu."""
        if self.veio_por_https():
            return False
        host = (self.headers.get("Host") or "").split(":")[0] or "seu-servidor"
        alvo = "https://" + host + "/"
        if html:
            corpo = PAGINA_HTTPS.replace("{{URL}}", alvo).encode("utf-8")
            self.responder(403, corpo, "text/html; charset=utf-8")
        else:
            self.responder(403, json.dumps(
                {"error": "esta rota exige HTTPS", "use": alvo}).encode())
        return True

    def sessao(self):
        """Sessao de login (cookie) valida, ou None."""
        bruto = self.headers.get("Cookie", "")
        if not bruto:
            return None
        try:
            c = SimpleCookie()
            c.load(bruto)
        except Exception:
            return None
        m = c.get(COOKIE_SESSAO)
        return ler_sessao(m.value) if m else None

    def autorizado(self):
        """Rotas /api/: sessao de login OU o PAINEL_TOKEN (scripts)."""
        if bool(TOKEN) and self._token_recebido() == TOKEN:
            return True
        return self.sessao() is not None

    def mesma_origem(self):
        """Contra CSRF nas acoes com cookie: se o navegador mandou Origin, ele
        tem de ser este mesmo host. (O cookie ja e SameSite=Lax.)"""
        origem = self.headers.get("Origin")
        if not origem:
            return True
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "")
        try:
            return urlparse(origem).netloc.lower() == host.split(",")[0].strip().lower()
        except Exception:
            return False

    def _prefixo_cookie(self):
        """Path do cookie: o prefixo do hub (/remoto) quando a requisicao vem
        dele, senao "/". Assim o cookie do painel nao vai para os outros
        sistemas do portal.tectop.com.br."""
        bruto = self.client_address[0] if self.client_address else ""
        p = self.headers.get("X-Forwarded-Prefix", "") if de_proxy_confiavel(bruto) else ""
        p = p.strip()
        return p if (p.startswith("/") and all(ch.isalnum() or ch in "/-_" for ch in p)) else "/"

    def _https_pelo_proxy(self):
        bruto = self.client_address[0] if self.client_address else ""
        proto = self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
        return de_proxy_confiavel(bruto) and proto == "https"

    def redirecionar(self, destino, cookie=None):
        self.send_response(303)
        self.send_header("Location", destino)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def cookie_sessao(self, sid, max_age):
        partes = [f"{COOKIE_SESSAO}={sid}", f"Path={self._prefixo_cookie()}",
                  f"Max-Age={int(max_age)}", "HttpOnly", "SameSite=Lax"]
        if self._https_pelo_proxy():
            partes.append("Secure")
        return "; ".join(partes)

    def pagina_login(self, erro="", email="", status=200):
        html = PAGINA_LOGIN.replace(
            "{{ERRO}}", f'<p class="erro">{_esc(erro)}</p>' if erro else "").replace(
            "{{EMAIL}}", _esc(email))
        self.responder(status, html.encode("utf-8"), "text/html; charset=utf-8")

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

        # --- login do painel (conta TecTop) ---
        if rota == "/entrar":
            if self.exigir_https(html=True):
                return
            n = int(self.headers.get("Content-Length") or 0)
            corpo = self.rfile.read(n).decode("utf-8", "replace") if 0 < n <= 4096 else ""
            campos = parse_qs(corpo)
            email = (campos.get("email", [""])[0]).strip()[:200]
            senha = campos.get("senha", [""])[0][:200]
            if not pode_tentar("login:" + self.ip_cliente()):
                return self.pagina_login("Muitas tentativas. Espere um minuto.", email, 429)
            if not email or not senha:
                return self.pagina_login("Informe e-mail e senha.", email, 400)
            ok, info = entrar_tectop(email, senha)
            if not ok:
                print(f"login recusado: {email} ({self.ip_cliente()})")
                return self.pagina_login(info, email, 401)
            sid = criar_sessao(email, info)
            print(f"login: {email} ({self.ip_cliente()})")
            # "./" e relativo: de /entrar volta para / (ou /remoto/ no hub).
            return self.redirecionar("./", self.cookie_sessao(sid, SESSAO_HORAS * 3600))
        if rota == "/sair":
            bruto = self.headers.get("Cookie", "")
            try:
                c = SimpleCookie()
                c.load(bruto)
                if c.get(COOKIE_SESSAO):
                    encerrar_sessao(c[COOKIE_SESSAO].value)
            except Exception:
                pass
            return self.redirecionar("./", self.cookie_sessao("", 0))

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
            if self.exigir_https():
                return
            ip = self.ip_cliente()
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
            # Fica de fora do HTTPS obrigatorio ate os scripts agendados nos
            # controladores de dominio apontarem para o endereco seguro.
            if not ADSYNC_ACEITA_HTTP and self.exigir_https():
                return
            if not self.autorizado_sync():
                return self.responder(401, b'{"error":"nao autorizado"}')
            d = self.ler_json() or {}
            try:
                with _lock:
                    n = autz.sync_ad(_con, d.get("dominio"), d.get("hostnames") or [])
                return self.json_ok({"ok": True, "total": n})
            except ValueError as e:
                return self.responder(400, json.dumps({"error": str(e)}).encode())

        if rota.startswith("/api/painel/") and not self.mesma_origem():
            return self.responder(403, b'{"error":"origem nao permitida"}')
        if rota.startswith("/api/painel/"):
            if self.exigir_https():
                return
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
            if rota.endswith("/operador"):
                try:
                    with _lock:
                        u = autz.adicionar_operador(_con, d.get("usuario"), d.get("obs"))
                    return self.json_ok({"ok": True, "usuario": u})
                except ValueError as e:
                    return self.responder(400, json.dumps({"error": str(e)}).encode())
            if rota.endswith("/operador-remover"):
                with _lock:
                    n = autz.remover_operador(_con, d.get("usuario"))
                return self.json_ok({"ok": True, "removidos": n})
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
            if rota.endswith("/autz-saida"):
                # Excecao por maquina: inicia seja quem for o usuario logado.
                # Nao enfileira corte nem libera nada agora - o heartbeat do
                # destino reavalia ao vivo, no proximo ciclo (~3s em sessao).
                with _lock:
                    autz.definir_autz_saida(_con, dev, bool(d.get("liberar")))
                return self.json_ok({"ok": True})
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
            if rota.endswith("/apagar"):
                # Remove o registro do painel. Serve para limpar ID antigo de
                # maquina reinstalada ou trocada. Maquina viva volta sozinha no
                # proximo heartbeat - por isso a tela so oferece isso offline.
                # O historico de sessoes fica: ele guarda o ID, nao o registro.
                with _lock:
                    _con.execute("DELETE FROM sessao WHERE alvo_id=? AND fim IS NULL", (dev,))
                    cur = _con.execute("DELETE FROM dispositivo WHERE id=?", (dev,))
                    _con.commit()
                    n = cur.rowcount
                return self.json_ok({"ok": True, "apagado": n > 0})
            return self.responder(404, b'{"error":"acao desconhecida"}')

        self.responder(404, b'{"error":"nao encontrado"}')

    def _get(self):
        rota = self.path.split("?")[0].rstrip("/")
        if rota in ("", "/"):
            # HTTPS antes do token: assim o token nao e conferido, nem registrado,
            # numa conexao em claro.
            if self.exigir_https(html=True):
                return
            # As telas exigem login com conta TecTop (o token nao abre mais).
            if self.sessao() is None:
                return self.pagina_login()
            return self.responder(200, PAGINA.encode("utf-8"), "text/html; charset=utf-8")
        if rota == "/api/sessions":
            if self.exigir_https():
                return
            if not self.autorizado():
                return self.responder(401, b'{"error":"nao autorizado"}')
            dados = consultar()
            ses = self.sessao()
            if ses:
                dados["usuario"] = {
                    "nome": ses["nome"], "email": ses["email"],
                    "expira": datetime.fromtimestamp(ses["expira"]).strftime("%d/%m %H:%M")}
            return self.json_ok(dados)
        if rota == "/ativar":
            if self.exigir_https(html=True):
                return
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
    n = aplicar_estrategia_global()
    if n:
        print(f"Estrategia global mudou: {n} maquina(s) vao receber no proximo heartbeat.")
    srv = ThreadingHTTPServer((BIND, PORTA), Handler)
    print(f"Painel DelexOne (com controle) em http://{BIND}:{PORTA}/")
    print("Login do painel: conta Supabase + permissao '" + ABA_PERMISSAO + "' "
          + ("(Supabase configurado)" if SUPABASE_URL and SUPABASE_KEY else "(SEM supabase.json: ninguem entra)"))
    print(f"Banco: {DB}")
    print("Clientes: POST /api/audit/conn e /api/heartbeat (sem token).")
    if TOKEN_SYNC:
        print("Token restrito de ad-sync: ATIVO")
    else:
        print("Token restrito de ad-sync: nao definido (PAINEL_TOKEN_SYNC)")
    print("Configuracao do cliente durante sessao: "
          + ("LIBERADA" if PERMITIR_CONFIG_REMOTA else "bloqueada (padrao do RustDesk)"))
    print("HTTPS obrigatorio no painel: " + ("SIM" if EXIGIR_HTTPS else "nao"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()

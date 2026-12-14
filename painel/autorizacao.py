#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Modulo de autorizacao do Painel TopDesk (etapa A).

MODELO
    Cada maquina tem um estado de autorizacao, calculado nesta ordem:
      ad          - hostname consta na lista exportada do Active Directory
      licenciada  - tem licenca com prazo ainda valido
      expirada    - teve licenca, o prazo acabou
      sem         - nunca foi autorizada

    O bloqueio efetivo e: suspensao manual  OU  (modo=aplicando E estado nao e
    'ad' nem 'licenciada').

MODO DE OPERACAO  (painel_cfg.modo)
    observando  - PADRAO. Calcula e mostra tudo, mas NAO bloqueia ninguem.
                  Use ate a lista do AD estar completa e conferida.
    aplicando   - passa a bloquear de fato quem nao esta autorizado.

    O padrao e 'observando' de proposito: ligar 'aplicando' com a lista do AD
    vazia bloquearia a frota inteira de uma vez, inclusive as maquinas por onde
    o suporte e prestado.

QUEM PODE INICIAR CONEXAO  (lista de operadores)
    Iniciar acesso remoto deixou de ser permissao de MAQUINA e passou a ser de
    PESSOA. A tabela 'operador' guarda contas do AD (sAMAccountName, sem
    dominio). Quem esta logado com conta fora da lista nao abre sessao, mesmo
    numa maquina que esta no AD.

    Duas excecoes, por maquina:
      dispositivo.autz_saida = 1  - libera a maquina para iniciar seja quem for
                                    o usuario logado (quiosque, maquina sem
                                    usuario interativo);
      dispositivo.bloq_saida = 1  - bloqueio manual, vence tudo.

    Maquina sem autorizacao (fora do AD e sem licenca valida) nunca inicia.

    TRAVA: enquanto a lista de operadores estiver vazia E nenhuma maquina
    estiver liberada, a regra NAO entra em vigor. Ligar assim tiraria o acesso
    de todo mundo de uma vez, inclusive das maquinas por onde o suporte e
    prestado - o mesmo cuidado que sync_ad toma ao recusar lista vazia.

LIMITE CONHECIDO (resolvido na etapa B)
    O bloqueio depende do cliente perguntar ao painel. Quem bloquear a saida
    para a porta do painel deixa de receber ordens e continua funcionando.
    Hostname e ID sao autodeclarados, entao tambem sao falsificaveis. Esta
    etapa e dissuasiva, nao inviolavel.
"""

import json
import secrets
import time
from datetime import datetime, timedelta, timezone

PRAZOS_VALIDOS = (5, 30, 90, 365)


def agora_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_schema(con):
    con.executescript("""
    CREATE TABLE IF NOT EXISTS ad_maquina (
        hostname   TEXT PRIMARY KEY,
        dominio    TEXT,
        atualizado TEXT
    );
    CREATE TABLE IF NOT EXISTS painel_cfg (
        chave TEXT PRIMARY KEY,
        valor TEXT
    );
    CREATE TABLE IF NOT EXISTS token (
        token          TEXT PRIMARY KEY,
        dias           INTEGER NOT NULL,
        obs            TEXT,
        criado         TEXT NOT NULL,
        expira_resgate TEXT NOT NULL,
        usado_em       TEXT,
        usado_por      TEXT
    );
    CREATE TABLE IF NOT EXISTS operador (
        usuario TEXT PRIMARY KEY,
        obs     TEXT,
        criado  TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS licenca_log (
        pk      INTEGER PRIMARY KEY AUTOINCREMENT,
        quando  TEXT, dispositivo TEXT, acao TEXT, dias INTEGER,
        expira  TEXT, token TEXT
    );
    """)
    cols = {r["name"] for r in con.execute("PRAGMA table_info(dispositivo)")}
    for c, tipo in (("licenca_token", "TEXT"), ("licenca_expira", "TEXT"),
                    ("bloq_efetivo", "INTEGER DEFAULT 0"),
                    ("bloq_saida", "INTEGER DEFAULT 0"),
                    ("autz_saida", "INTEGER DEFAULT 0"),
                    ("authz_ts", "INTEGER DEFAULT 0")):
        if c not in cols:
            con.execute(f"ALTER TABLE dispositivo ADD COLUMN {c} {tipo}")
    con.execute("INSERT OR IGNORE INTO painel_cfg (chave, valor) VALUES ('modo','observando')")
    con.commit()


def cfg_get(con, chave, padrao=""):
    r = con.execute("SELECT valor FROM painel_cfg WHERE chave=?", (chave,)).fetchone()
    return r["valor"] if r else padrao


def cfg_set(con, chave, valor):
    con.execute("INSERT INTO painel_cfg (chave, valor) VALUES (?,?)"
                " ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor", (chave, str(valor)))
    con.commit()


def _ad_tem(con, hostname):
    if not hostname:
        return None
    r = con.execute("SELECT dominio FROM ad_maquina WHERE hostname=?",
                    (hostname.strip().lower(),)).fetchone()
    return r["dominio"] if r else None


def estado(con, disp):
    """Devolve (estado, detalhe) para uma linha da tabela dispositivo."""
    dom = _ad_tem(con, (disp["hostname"] or "").lower() if disp["hostname"] else None)
    if dom:
        return "ad", dom
    exp = disp["licenca_expira"] if "licenca_expira" in disp.keys() else None
    if exp:
        if exp > agora_iso():
            return "licenciada", exp
        return "expirada", exp
    return "sem", None


def autorizada(est):
    return est in ("ad", "licenciada")


def deve_bloquear(con, disp):
    """Bloqueio efetivo = suspensao manual OU falta de autorizacao no modo aplicando."""
    if disp["bloqueado"]:
        return True, "manual"
    est, _ = estado(con, disp)
    if not autorizada(est) and cfg_get(con, "modo", "observando") == "aplicando":
        return True, est
    return False, None


def emitir_licenca(con, dispositivo, dias):
    if dias not in PRAZOS_VALIDOS:
        raise ValueError(f"prazo invalido; use um de {PRAZOS_VALIDOS}")
    token = secrets.token_urlsafe(18)
    expira = (datetime.now(timezone.utc) + timedelta(days=int(dias))).isoformat(timespec="seconds")
    con.execute("INSERT OR IGNORE INTO dispositivo (id) VALUES (?)", (dispositivo,))
    con.execute("UPDATE dispositivo SET licenca_token=?, licenca_expira=? WHERE id=?",
                (token, expira, dispositivo))
    con.execute("INSERT INTO licenca_log (quando, dispositivo, acao, dias, expira, token)"
                " VALUES (?,?,?,?,?,?)",
                (agora_iso(), dispositivo, "emitir", int(dias), expira, token))
    con.commit()
    return {"token": token, "expira": expira, "dias": int(dias)}


def revogar_licenca(con, dispositivo):
    con.execute("UPDATE dispositivo SET licenca_token=NULL, licenca_expira=NULL WHERE id=?",
                (dispositivo,))
    con.execute("INSERT INTO licenca_log (quando, dispositivo, acao) VALUES (?,?,?)",
                (agora_iso(), dispositivo, "revogar"))
    con.commit()


def sync_ad(con, dominio, hostnames):
    """Substitui a lista de maquinas daquele dominio. Nao mexe nos outros."""
    dominio = (dominio or "").strip().lower()
    if not dominio:
        raise ValueError("dominio obrigatorio")
    limpos = sorted({str(h).strip().lower() for h in hostnames if str(h).strip()})
    # Lista vazia apagaria o dominio e tiraria a autorizacao de todas as
    # maquinas dele de uma vez. Quase sempre e falha de coleta, nao intencao.
    # Para remover um dominio de proposito, use ad-remover.
    if not limpos:
        raise ValueError("lista vazia recusada; para remover um dominio use ad-remover")
    con.execute("DELETE FROM ad_maquina WHERE dominio=?", (dominio,))
    con.executemany("INSERT OR REPLACE INTO ad_maquina (hostname, dominio, atualizado)"
                    " VALUES (?,?,?)", [(h, dominio, agora_iso()) for h in limpos])
    con.commit()
    return len(limpos)


def resumo_ad(con):
    return [dict(r) for r in con.execute(
        "SELECT dominio, COUNT(*) total, MAX(atualizado) atualizado"
        " FROM ad_maquina GROUP BY dominio ORDER BY dominio")]


# --------------------------------------------------------------- tokens
# Fluxo: o operador gera um token com prazo, entrega a pessoa, e ela ativa
# sozinha na pagina publica /ativar informando o token e o ID da maquina.
# Cada token vale para UMA maquina e some depois de usado.

DIAS_PARA_RESGATE = 30       # prazo para o token ser usado; nao e a licenca


def criar_token(con, dias, obs=None, dias_resgate=DIAS_PARA_RESGATE):
    if dias not in PRAZOS_VALIDOS:
        raise ValueError(f"prazo invalido; use um de {PRAZOS_VALIDOS}")
    tk = secrets.token_urlsafe(15)
    resgate = (datetime.now(timezone.utc) + timedelta(days=int(dias_resgate))).isoformat(timespec="seconds")
    con.execute("INSERT INTO token (token, dias, obs, criado, expira_resgate)"
                " VALUES (?,?,?,?,?)", (tk, int(dias), (obs or "").strip() or None,
                                        agora_iso(), resgate))
    con.commit()
    return {"token": tk, "dias": int(dias), "expira_resgate": resgate}


def listar_tokens(con, limite=200):
    return [dict(r) for r in con.execute(
        "SELECT * FROM token ORDER BY usado_em IS NOT NULL, criado DESC LIMIT ?", (limite,))]


def apagar_token(con, tk):
    con.execute("DELETE FROM token WHERE token=? AND usado_em IS NULL", (tk,))
    con.commit()


def resgatar(con, tk, dispositivo):
    """Chamado pela pagina publica. Devolve (ok, mensagem)."""
    tk = (tk or "").strip()
    dispositivo = (dispositivo or "").strip().replace(" ", "")
    if not tk or not dispositivo:
        return False, "Informe o token e o ID da maquina."
    r = con.execute("SELECT * FROM token WHERE token=?", (tk,)).fetchone()
    # Mensagem unica para token inexistente, ja usado ou vencido: nao entrega
    # pistas a quem estiver tentando adivinhar.
    if not r or r["usado_em"] or r["expira_resgate"] <= agora_iso():
        return False, "Token invalido, ja utilizado ou fora do prazo."
    d = con.execute("SELECT id FROM dispositivo WHERE id=?", (dispositivo,)).fetchone()
    if not d:
        return False, ("Nao encontrei essa maquina. Abra o DelexOne nela, confira o ID"
                       " e tente de novo em alguns instantes.")
    expira = (datetime.now(timezone.utc) + timedelta(days=int(r["dias"]))).isoformat(timespec="seconds")
    con.execute("UPDATE dispositivo SET licenca_token=?, licenca_expira=? WHERE id=?",
                (tk, expira, dispositivo))
    con.execute("UPDATE token SET usado_em=?, usado_por=? WHERE token=?",
                (agora_iso(), dispositivo, tk))
    con.execute("INSERT INTO licenca_log (quando, dispositivo, acao, dias, expira, token)"
                " VALUES (?,?,?,?,?,?)",
                (agora_iso(), dispositivo, "resgate", int(r["dias"]), expira, tk))
    con.commit()
    return True, f"Maquina liberada por {r['dias']} dia(s)."


# ----------------------------------------------------- quem pode INICIAR
# Ver "QUEM PODE INICIAR CONEXAO" no topo do arquivo.

def norm_usuario(u):
    """Normaliza a conta: TECTOP\\joao, joao@tectop.local e Joao viram 'joao'."""
    u = str(u or "").strip().lower()
    if not u:
        return ""
    for sep in ("\\", "/"):
        if sep in u:
            u = u.rsplit(sep, 1)[1]
    if "@" in u:
        u = u.split("@", 1)[0]
    return u.strip()


def listar_operadores(con):
    return [dict(r) for r in con.execute(
        "SELECT usuario, obs, criado FROM operador ORDER BY usuario")]


def adicionar_operador(con, usuario, obs=None):
    u = norm_usuario(usuario)
    if not u:
        raise ValueError("informe a conta do AD")
    con.execute("INSERT INTO operador (usuario, obs, criado) VALUES (?,?,?)"
                " ON CONFLICT(usuario) DO UPDATE SET obs=excluded.obs",
                (u, (obs or "").strip() or None, agora_iso()))
    con.commit()
    return u


def remover_operador(con, usuario):
    cur = con.execute("DELETE FROM operador WHERE usuario=?", (norm_usuario(usuario),))
    con.commit()
    return cur.rowcount


def _e_operador(con, usuario):
    if not usuario:
        return False
    return con.execute("SELECT 1 FROM operador WHERE usuario=?",
                       (usuario,)).fetchone() is not None


def lista_saida_ativa(con):
    """A regra de 'so alguns iniciam' esta valendo? Ver TRAVA no topo."""
    if con.execute("SELECT 1 FROM operador LIMIT 1").fetchone():
        return True
    return con.execute("SELECT 1 FROM dispositivo WHERE autz_saida=1"
                       " LIMIT 1").fetchone() is not None


def definir_autz_saida(con, dispositivo, liberar):
    """Libera (ou tira) a excecao por maquina: inicia seja quem for o usuario."""
    con.execute("INSERT OR IGNORE INTO dispositivo (id) VALUES (?)", (dispositivo,))
    con.execute("UPDATE dispositivo SET autz_saida=?, authz_ts=? WHERE id=?",
                (1 if liberar else 0, int(time.time()), dispositivo))
    con.commit()


def _tem(disp, col):
    return col in disp.keys()


def pode_iniciar(con, disp):
    """Esta maquina pode INICIAR conexao agora? Devolve (pode, motivo).

    O motivo serve ao painel: 'manual', 'sem', 'expirada' e 'operador' quando
    nao pode; 'maquina' e 'operador' quando pode, dizendo o que liberou."""
    if _tem(disp, "bloq_saida") and int(disp["bloq_saida"] or 0):
        return False, "manual"

    est, _ = estado(con, disp)
    ativa = lista_saida_ativa(con)

    # Sem autorizacao nunca inicia. Antes isso valia so no modo aplicando;
    # com a lista de operadores em uso, vale nos dois modos.
    if not autorizada(est):
        if ativa or cfg_get(con, "modo", "observando") == "aplicando":
            return False, est
        return True, None

    if not ativa:
        return True, None                      # trava: regra desligada

    if _tem(disp, "autz_saida") and int(disp["autz_saida"] or 0):
        return True, "maquina"

    u = norm_usuario(disp["usuario"] if _tem(disp, "usuario") else "")
    if u and _e_operador(con, u):
        return True, "operador"
    return False, "operador"


# --------------------------------------------------------------- autorizacao do cliente
# Contrato enviado no heartbeat. O cliente obedece e, sem autorizacao valida,
# pede o token ao usuario.
#
#   entrada  - pode receber conexoes
#   saida    - pode iniciar conexoes
#   ate      - validade desta autorizacao; o cliente para quando vencer
#   motivo   - texto curto mostrado no pop-up

TOLERANCIA_DIAS = 7          # quanto tempo a autorizacao vale sem renovar


MOTIVO_SAIDA = {
    "manual": "Esta maquina nao pode iniciar conexoes.",
    "operador": "Sua conta nao tem permissao para iniciar acesso remoto.",
}


def autorizacao(con, disp):
    """Monta o veredito para uma maquina. Bloqueio manual sempre vence."""
    est, det = estado(con, disp)
    bloq_entrada = bool(disp["bloqueado"])
    pode_sair, mot_saida = pode_iniciar(con, disp)

    if est == "expirada":
        motivo = "Licenca vencida em " + str(det)[:10] + "."
        entrada = saida = False
    elif est == "sem":
        motivo = "Esta maquina ainda nao foi liberada."
        entrada = saida = False
    else:
        motivo = ""
        entrada = not bloq_entrada
        saida = pode_sair
        if bloq_entrada and not saida:
            motivo = "Acesso suspenso pelo administrador."
        elif not saida:
            motivo = MOTIVO_SAIDA.get(mot_saida,
                                      "Esta maquina nao pode iniciar conexoes.")
        elif bloq_entrada:
            motivo = "Esta maquina nao pode receber conexoes."

    ate = (datetime.now(timezone.utc) + timedelta(days=TOLERANCIA_DIAS)).isoformat(timespec="seconds")
    # Se a licenca vence antes da tolerancia, ela manda.
    if est == "licenciada" and det and det < ate:
        ate = det
    return {"entrada": entrada, "saida": saida, "ate": ate, "motivo": motivo,
            "estado": est}


def definir_bloqueio_saida(con, dispositivo, bloquear):
    con.execute("INSERT OR IGNORE INTO dispositivo (id) VALUES (?)", (dispositivo,))
    con.execute("UPDATE dispositivo SET bloq_saida=?, authz_ts=? WHERE id=?",
                (1 if bloquear else 0, int(time.time()), dispositivo))
    con.commit()


def remover_dominio(con, dominio):
    """Remocao explicita de um dominio da lista do AD."""
    dominio = (dominio or "").strip().lower()
    if not dominio:
        raise ValueError("dominio obrigatorio")
    n = con.execute("SELECT COUNT(*) c FROM ad_maquina WHERE dominio=?", (dominio,)).fetchone()["c"]
    con.execute("DELETE FROM ad_maquina WHERE dominio=?", (dominio,))
    con.commit()
    return n

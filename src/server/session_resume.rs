// TopDesk: retomada de sessao quando o processo do servidor e reiniciado.
//
// No Windows, trocar de usuario muda a sessao de console. O servico mata o
// processo `--server` da sessao antiga e sobe outro na nova (ver
// `platform::windows`, `launch_server`). A tabela `SESSIONS`, que guarda a
// autorizacao ja concedida, e estatica DENTRO do processo: morre junto. Quem
// entrou por clique nao tem senha para reapresentar, e na tela de login nao ha
// ninguem para aceitar de novo - o acesso simplesmente acaba.
//
// Aqui a autorizacao e registrada fora do processo. Se a mesma origem voltar em
// poucos minutos, com o mesmo `session_id` e o mesmo IP, ela entra sem novo
// aceite.
//
// A marca e apagada em todo encerramento ordenado: o visualizador fechou, o
// gerenciador de conexoes fechou, o painel derrubou. Ela so sobrevive quando o
// processo morre sem rodar nada - `ipc.rs` termina com `std::process::exit`,
// que nao executa destrutor nenhum -, que e exatamente o caso a cobrir.
//
// Nada sensivel vai para o disco: gravamos apenas o SHA-256 da chave, porque e
// o `session_id` que autoriza a retomada e ele nao pode ficar legivel em
// arquivo.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use hbb_common::{config::Config, log};
use sha2::{Digest, Sha256};

/// Quanto tempo uma autorizacao interrompida continua valendo. Cobre o intervalo
/// entre o servico matar o processo e o visualizador reconectar - normalmente de
/// 5 a 20 segundos -, com folga para maquina lenta. Passado isso, o aceite volta
/// a ser pedido.
const WINDOW_SECS: u64 = 180;

lazy_static::lazy_static! {
    static ref LOCK: Mutex<()> = Mutex::new(());
}

fn file() -> PathBuf {
    Config::path("session-resume.json")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn mark(peer_id: &str, name: &str, session_id: u64, ip: &str) -> String {
    let mut h = Sha256::new();
    // O separador evita que ("ab","c") e ("a","bc") gerem a mesma marca.
    for parte in [peer_id.as_bytes(), name.as_bytes(), ip.as_bytes()] {
        h.update(parte);
        h.update([0u8]);
    }
    h.update(session_id.to_be_bytes());
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

fn read() -> HashMap<String, u64> {
    match std::fs::read_to_string(file()) {
        Ok(dados) => serde_json::from_str(&dados).unwrap_or_default(),
        Err(_) => HashMap::new(),
    }
}

fn write(marcas: &HashMap<String, u64>) {
    let caminho = file();
    let Ok(dados) = serde_json::to_string(marcas) else {
        return;
    };
    // Grava em arquivo temporario e renomeia: se o processo for morto no meio,
    // o arquivo bom continua intacto.
    let tmp = caminho.with_extension("tmp");
    if let Err(e) = std::fs::write(&tmp, dados) {
        log::warn!("Failed to write session resume marks: {e}");
        return;
    }
    if let Err(e) = std::fs::rename(&tmp, &caminho) {
        log::warn!("Failed to replace session resume marks: {e}");
        std::fs::remove_file(&tmp).ok();
    }
}

fn prune(marcas: &mut HashMap<String, u64>) {
    let agora = now();
    // `saturating_sub` protege contra relogio que andou para tras.
    marcas.retain(|_, t| agora.saturating_sub(*t) <= WINDOW_SECS);
}

/// Registra que esta origem esta autorizada agora.
pub fn remember(peer_id: &str, name: &str, session_id: u64, ip: &str) {
    if peer_id.is_empty() || ip.is_empty() || session_id == 0 {
        return;
    }
    let _guarda = LOCK.lock().unwrap();
    let mut marcas = read();
    prune(&mut marcas);
    marcas.insert(mark(peer_id, name, session_id, ip), now());
    write(&marcas);
}

/// Encerramento ordenado: a autorizacao nao vale mais.
pub fn forget(peer_id: &str, name: &str, session_id: u64, ip: &str) {
    if peer_id.is_empty() || ip.is_empty() || session_id == 0 {
        return;
    }
    let _guarda = LOCK.lock().unwrap();
    let mut marcas = read();
    let antes = marcas.len();
    let removeu = marcas.remove(&mark(peer_id, name, session_id, ip)).is_some();
    prune(&mut marcas);
    if removeu || marcas.len() != antes {
        write(&marcas);
    }
}

/// Esta origem e uma sessao autorizada que foi interrompida ha pouco?
pub fn can_resume(peer_id: &str, name: &str, session_id: u64, ip: &str) -> bool {
    if peer_id.is_empty() || ip.is_empty() || session_id == 0 {
        return false;
    }
    let _guarda = LOCK.lock().unwrap();
    let mut marcas = read();
    prune(&mut marcas);
    marcas.contains_key(&mark(peer_id, name, session_id, ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    // As marcas de origens diferentes nao podem colidir.
    #[test]
    fn marcas_sao_distintas() {
        let a = mark("111", "pedro", 7, "10.0.0.1");
        assert_ne!(a, mark("112", "pedro", 7, "10.0.0.1"), "peer diferente");
        assert_ne!(a, mark("111", "lara", 7, "10.0.0.1"), "nome diferente");
        assert_ne!(a, mark("111", "pedro", 8, "10.0.0.1"), "sessao diferente");
        assert_ne!(a, mark("111", "pedro", 7, "10.0.0.2"), "ip diferente");
        assert_eq!(a, mark("111", "pedro", 7, "10.0.0.1"), "mesma origem");
        // Sem separador, ("ab","c") e ("a","bc") dariam a mesma marca.
        assert_ne!(mark("ab", "c", 1, "x"), mark("a", "bc", 1, "x"));
    }

    #[test]
    fn expira_na_janela() {
        let mut marcas = HashMap::new();
        marcas.insert("recente".to_owned(), now());
        marcas.insert("no_limite".to_owned(), now() - WINDOW_SECS);
        marcas.insert("velha".to_owned(), now() - WINDOW_SECS - 1);
        prune(&mut marcas);
        assert!(marcas.contains_key("recente"));
        assert!(marcas.contains_key("no_limite"));
        assert!(!marcas.contains_key("velha"), "fora da janela deve sair");
    }

    #[test]
    fn sem_dados_nao_retoma() {
        assert!(!can_resume("", "pedro", 7, "10.0.0.1"));
        assert!(!can_resume("111", "pedro", 7, ""));
        assert!(!can_resume("111", "pedro", 0, "10.0.0.1"));
    }
}

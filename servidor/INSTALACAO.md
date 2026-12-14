# Instalação do servidor DelexOne (Docker + túnel da Cloudflare)

O servidor tem quatro contêineres:

| Contêiner | O que faz | Porta interna |
|---|---|---|
| `delexone-hbbs` | registra os IDs e inicia as conexões | 21118 (WebSocket) |
| `delexone-hbbr` | retransmite a imagem, o teclado e os arquivos | 21119 (WebSocket) |
| `delexone-painel` | painel web + API que os clientes usam | 21114 |
| `delexone-tunel` | túnel da Cloudflare (cloudflared) | — |

Nenhuma porta é aberta no roteador. O app DelexOne já sai compilado para usar
`https://delexone.delexinformatica.com` e WebSocket seguro
(`wss://delexone.delexinformatica.com/ws/id` e `/ws/relay`). Por isso ele
passa pelo túnel.

> **Limitação do túnel:** como tudo passa pela Cloudflare, as sessões nunca
> são diretas (P2P) entre as máquinas. A imagem vai sempre pelo hbbr, através
> do túnel. Para suporte técnico isso funciona bem. Se um dia a latência
> incomodar, dá para pôr o servidor numa VPS com as portas 21115–21117/TCP e
> 21116/UDP abertas (veja o fim deste guia).

## 1. Pré-requisitos

- Uma máquina Linux com Docker e o plugin `docker compose`.
- O domínio `delexinformatica.com` gerenciado pela Cloudflare.

## 2. Baixar o projeto

```bash
sudo git clone https://github.com/pedro-0nline/delexone /opt/delexone
cd /opt/delexone/servidor
```

## 3. Chaves do hbbs

A chave pública já está compilada no app. Copie para `servidor/data/` os dois
arquivos que foram entregues fora do Git:

```
/opt/delexone/servidor/data/id_ed25519       (privada: não compartilhe)
/opt/delexone/servidor/data/id_ed25519.pub
```

```bash
sudo chmod 600 data/id_ed25519
```

Se a pasta `data/` estiver vazia, o hbbs gera um par novo no primeiro start.
Aí o conteúdo do `id_ed25519.pub` precisa ir para `RS_PUB_KEY`, em
`libs/hbb_common/src/config.rs`, e o app tem que ser compilado de novo.

## 4. Criar o túnel na Cloudflare

1. Abra **Zero Trust → Networks → Tunnels → Create a tunnel → Cloudflared**,
   com o nome `delexone`.
2. Em **Docker**, copie só o token, que é o texto depois de `--token`.
3. Na aba **Public Hostname**, crie três rotas para
   `delexone.delexinformatica.com`, **nesta ordem**:

   | Subdomínio | Domínio | Path | Service |
   |---|---|---|---|
   | delexone | delexinformatica.com | `^/ws/id` | `HTTP` → `hbbs:21118` |
   | delexone | delexinformatica.com | `^/ws/relay` | `HTTP` → `hbbr:21119` |
   | delexone | delexinformatica.com | *(vazio)* | `HTTP` → `painel:21114` |

   A Cloudflare cria o DNS sozinha. Em **SSL/TLS**, o modo pode ficar
   "Full". Em **Network**, deixe **WebSockets** ligado (já vem ligado).

## 5. Configurar o `.env`

```bash
cp .env.example .env
nano .env
```

- `TUNNEL_TOKEN`: o token do passo 4.
- `PAINEL_TOKEN` e `PAINEL_TOKEN_SYNC`: tokens longos, um diferente do outro.
- `PAINEL_SUPABASE_URL` e `PAINEL_SUPABASE_KEY`: do seu projeto Supabase
  (chave `anon`).

## 6. Permissões no Supabase

No Supabase do DelexOne, abra **SQL Editor**, cole o conteúdo de
[supabase.sql](supabase.sql) e clique em **Run**. Isso cria a função
`atd_tem`, que o painel usa para checar a permissão `acesso_remoto`. Depois
crie os usuários em **Authentication → Users** e libere cada um com o
`insert` que está no fim do arquivo.

## 7. Subir

```bash
docker compose up -d
docker compose ps
docker compose logs -f cloudflared   # deve mostrar "Registered tunnel connection"
```

Confira:

- `https://delexone.delexinformatica.com/health` deve responder `{"ok": true}`;
- `https://delexone.delexinformatica.com/` deve abrir o login do painel;
- no app DelexOne, o ID aparece e o status fica "Pronto".

## 8. Atualizar

```bash
cd /opt/delexone && sudo git pull
cd servidor && docker compose up -d
docker compose restart painel
```

## Alternativa sem túnel (VPS com portas abertas)

Para conexões diretas e com menos latência, rode o mesmo compose numa VPS e
publique as portas do hbbs e do hbbr:

```yaml
  hbbs:
    ports: ["21115:21115", "21116:21116", "21116:21116/udp", "21118:21118"]
  hbbr:
    ports: ["21117:21117", "21119:21119"]
```

O painel fica atrás de um proxy HTTPS (Traefik, Caddy ou o próprio túnel).
No app, tire `allow-websocket` dos padrões em `config.rs`, para ele voltar a
usar TCP/UDP direto.

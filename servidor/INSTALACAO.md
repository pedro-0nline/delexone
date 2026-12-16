# Instalação do servidor DelexOne (Docker + nginx, portas abertas)

O servidor tem cinco contêineres:

| Contêiner | O que faz | Porta |
|---|---|---|
| `delexone-hbbs` | registra os IDs e inicia as conexões | 21115/tcp, 21116/tcp, 21116/udp |
| `delexone-hbbr` | retransmite a imagem, o teclado e os arquivos | 21117/tcp |
| `delexone-painel` | painel web + API que os clientes usam | 21114 (só interna) |
| `delexone-instalador` | serve os instaladores em `/install/` | 80 (só interna) |
| `delexone-nginx` | Nginx Proxy Manager: HTTPS do painel e do `/install` | 80, 443, 81 (admin) |

O app DelexOne sai compilado para `delexone.delexinformatica.com`: fala com o
hbbs/hbbr por TCP/UDP direto e com o painel por
`https://delexone.delexinformatica.com`.

> **Por que não túnel da Cloudflare:** o hbbs gratuito só aceita o registro
> de um dispositivo por **UDP 21116**. Quando o registro chega por
> WebSocket/TCP ele responde `NOT_SUPPORT` e o app fica para sempre em
> "Conectando à rede do DelexOne...". Registro por WebSocket só existe no
> RustDesk Server Pro.

## 1. Pré-requisitos

- Uma máquina com Docker e o plugin `docker compose` (Linux ou Docker Desktop
  no Windows).
- IP público de verdade (não CGNAT) ou uma VPS.
- O domínio `delexinformatica.com` gerenciado pela Cloudflare.

## 2. Baixar o projeto

```bash
git clone https://github.com/pedro-0nline/delexone
cd delexone/servidor
```

## 3. Chaves do hbbs

A chave pública já está compilada no app. Copie para `servidor/data/` os dois
arquivos que foram entregues fora do Git:

```
servidor/data/id_ed25519       (privada: não compartilhe)
servidor/data/id_ed25519.pub
```

Se a pasta `data/` estiver vazia, o hbbs gera um par novo no primeiro start.
Aí o conteúdo do `id_ed25519.pub` precisa ir para `RS_PUB_KEY`, em
`libs/hbb_common/src/config.rs`, e o app tem que ser compilado de novo.

## 4. Rede

**Roteador:** redirecione para o IP interno do servidor:

| Porta | Protocolo | Para |
|---|---|---|
| 80, 443 | TCP | nginx (HTTPS e emissão do certificado) |
| 21115, 21116, 21117 | TCP | hbbs e hbbr |
| 21116 | **UDP** | hbbs (registro dos dispositivos) |

Não redirecione a **81**: é a tela de administração do nginx.

**Firewall do Windows** (se o servidor for Windows), como administrador:

```powershell
New-NetFirewallRule -DisplayName "DelexOne TCP" -Direction Inbound -Protocol TCP -LocalPort 80,443,21115-21117 -Action Allow
New-NetFirewallRule -DisplayName "DelexOne UDP" -Direction Inbound -Protocol UDP -LocalPort 21116 -Action Allow
```

**DNS na Cloudflare:** registro `A` `delexone` → IP público do servidor, com
o proxy **desligado** ("DNS only", nuvem cinza). Com a nuvem laranja a
Cloudflare engole as portas 21115-21117. Se existir um túnel antigo
(`delexone-tunel`), apague as rotas dele em Zero Trust → Tunnels antes, senão
o registro continua apontando para o túnel.

## 5. Configurar o `.env`

```bash
cp .env.example .env
nano .env
```

- `PAINEL_TOKEN` e `PAINEL_TOKEN_SYNC`: tokens longos, um diferente do outro.
- `PAINEL_SUPABASE_URL` e `PAINEL_SUPABASE_KEY`: do seu projeto Supabase
  (chave `anon`).

## 6. Permissões no Supabase

No Supabase do DelexOne, abra **SQL Editor**, cole o conteúdo de
[supabase.sql](supabase.sql) e clique em **Run**. Isso cria a função
`atd_tem`, que o painel usa para checar a permissão `acesso_remoto`. Depois
crie os usuários em **Authentication → Users** e libere cada um com o
`insert` que está no fim do arquivo.

## 7. Instaladores

Coloque o `.exe` e o `.msi` gerados pelo GitHub Actions na pasta `install/`
da raiz do repositório (fica fora do Git). Eles aparecem em
`https://delexone.delexinformatica.com/install/`.

## 8. Subir

```bash
docker compose up -d
docker compose ps
```

## 9. Configurar o nginx (Nginx Proxy Manager)

1. Abra `http://IP-DO-SERVIDOR:81` na rede local. No primeiro acesso ele pede
   para criar o usuário administrador.
2. **Hosts → Proxy Hosts → Add Proxy Host**:
   - Domain Names: `delexone.delexinformatica.com`
   - Scheme `http`, Forward Hostname `painel`, Forward Port `21114`
   - Marque **Block Common Exploits**.
3. Aba **Custom locations → Add location**:
   - Location `/install`, Scheme `http`, Forward Hostname `instalador`,
     Forward Port `80`.
4. Aba **SSL**: **Request a new SSL Certificate**, marque **Force SSL** e
   **HTTP/2 Support**, aceite os termos e salve. A porta 80 precisa estar
   aberta para o Let's Encrypt validar.

Confira:

- `https://delexone.delexinformatica.com/health` deve responder `{"ok": true}`;
- `https://delexone.delexinformatica.com/` deve abrir o login do painel;
- `https://delexone.delexinformatica.com/install/` deve listar os instaladores;
- de fora da rede, `Test-NetConnection delexone.delexinformatica.com -Port 21116`
  deve dar `True` com o IP do servidor (não 104.21.x / 172.67.x da Cloudflare);
- no app DelexOne, o ID aparece e o status fica "Pronto".

## 10. Atualizar

```bash
git pull
docker compose up -d
docker compose restart painel
```

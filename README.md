# DelexOne

*Conectando você ao que importa.*

DelexOne é o aplicativo de acesso remoto da **PPCF**, usado para
prestar suporte técnico aos seus clientes. É um fork do
[RustDesk](https://github.com/rustdesk/rustdesk), distribuído sob a mesma
licença, a [AGPL-3.0](LICENCE).

O que muda em relação ao RustDesk:

- conecta apenas ao servidor próprio, configurado em
  [libs/hbb_common/src/config.rs](libs/hbb_common/src/config.rs);
- marca, nome e cores do DelexOne (fundo escuro, branco e verde `#39E15A`);
- não consulta nem instala atualizações do RustDesk — as atualizações são
  distribuídas pela própria PPCF;
- sem o driver de impressora remota do RustDesk, que é de código fechado;
- a sessão autorizada sobrevive à troca de usuário do Windows: por até 3
  minutos, a mesma origem reconecta sem pedir novo aceite
  ([src/server/session_resume.rs](src/server/session_resume.rs)).

O README original do RustDesk está em
[docs/README-RUSTDESK.md](docs/README-RUSTDESK.md).

## Servidor

Docker (hbbs, hbbr, painel e túnel da Cloudflare) em [servidor/](servidor/).
Veja [servidor/INSTALACAO.md](servidor/INSTALACAO.md).

## Como é compilado

Todos os instaladores são compilados pelo GitHub Actions a partir deste
repositório, pelos workflows em [.github/workflows](.github/workflows):
`build-windows-custom.yml` (MSI e EXE), `build-macos-custom.yml` e
`build-android-custom.yml`.

## Privacy policy

See [PRIVACIDADE.md](PRIVACIDADE.md) (in Portuguese, with an English summary).
DelexOne sends device and session data only to servers operated by PPCF, for technical support, security and license management.

## Licença

AGPL-3.0. RustDesk © Purslane Tech Pte. Ltd.; modificações deste fork ©
PPCF.

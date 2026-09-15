# TopDesk

TopDesk é o aplicativo de acesso remoto da **Tectop Tecnologia**, usado para
prestar suporte técnico aos seus clientes. É um fork do
[RustDesk](https://github.com/rustdesk/rustdesk), distribuído sob a mesma
licença, a [AGPL-3.0](LICENCE).

O que muda em relação ao RustDesk:

- conecta apenas ao servidor da Tectop (`remoto.tectop.com.br`);
- marca, nome e cores da Tectop;
- não consulta nem instala atualizações do RustDesk — as atualizações são
  distribuídas pela própria Tectop;
- sem o driver de impressora remota do RustDesk, que é de código fechado.

O README original do RustDesk está em
[docs/README-RUSTDESK.md](docs/README-RUSTDESK.md).

## Como é compilado

Todos os instaladores são compilados pelo GitHub Actions a partir deste
repositório, pelos workflows em [.github/workflows](.github/workflows):
`build-windows-custom.yml` (MSI e EXE), `build-macos-custom.yml` e
`build-android-custom.yml`.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io/),
certificate by [SignPath Foundation](https://signpath.org/).

- Committers and reviewers: [@pedro-0nline](https://github.com/pedro-0nline)
- Approvers: [@pedro-0nline](https://github.com/pedro-0nline)

Only builds produced by the GitHub Actions workflows of this repository are
signed, and each release is approved manually before signing.

## Privacy policy

See [PRIVACIDADE.md](PRIVACIDADE.md) (in Portuguese, with an English summary).
TopDesk sends device and session data only to servers operated by Tectop
Tecnologia, for technical support, security and license management.

## Licença

AGPL-3.0. RustDesk © Purslane Tech Pte. Ltd.; modificações deste fork ©
Tectop Tecnologia.

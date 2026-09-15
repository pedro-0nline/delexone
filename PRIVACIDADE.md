# Política de privacidade do TopDesk

Última atualização: 15/09/2026

O TopDesk é operado pela **Tectop Tecnologia** para prestar suporte técnico
remoto. Esta política descreve o que o programa transmite, para onde e por
quanto tempo os dados são guardados.

## Para onde os dados vão

O TopDesk se comunica **somente com servidores operados pela Tectop**
(`remoto.tectop.com.br`). Ele não envia dados à RustDesk, à Purslane Tech nem a
outros terceiros, e não consulta atualizações na internet.

A única exceção é opcional: se um usuário ativar a verificação em duas etapas
pelo Telegram, o código de verificação é enviado pela API do Telegram.

## O que é transmitido

| Dado | Quando | Finalidade |
|---|---|---|
| ID do TopDesk e endereço IP | ao conectar ao servidor | localizar a máquina e estabelecer conexões |
| Nome do computador, usuário conectado ao Windows, sistema operacional, processador, memória e versão do TopDesk | ao iniciar e periodicamente | inventário e suporte |
| Sinal de presença, com as sessões em andamento | a cada poucos segundos | saber quais máquinas estão online e aplicar bloqueios |
| Sessões: quem acessou qual máquina, IP de origem, tipo de acesso, início e fim | a cada sessão | segurança e auditoria |
| Transferência de arquivos: a pasta, e nome e tamanho de até 10 arquivos | a cada transferência | segurança e auditoria |
| Alertas de segurança, como tentativas de acesso bloqueadas | quando ocorrem | segurança |
| Código de ativação e ID da máquina | ao ativar uma licença | controle de licenças |

O conteúdo das sessões — imagem da tela, teclado, mouse e arquivos — é
criptografado entre as duas máquinas. Quando a conexão passa pelo servidor de
retransmissão da Tectop, ele apenas encaminha os dados, sem acesso ao conteúdo.

Em redes de clientes com Active Directory, o administrador pode enviar à Tectop
a lista de nomes dos computadores do domínio, usada para autorizar essas
máquinas.

## Por quanto tempo

- Registros de sessões, de transferência de arquivos e alertas: **90 dias**.
- Cadastro da máquina, autorizações e licenças: enquanto a máquina estiver em
  uso; podem ser excluídos a pedido.

## Quem tem acesso

Os dados ficam em servidor próprio da Tectop Tecnologia, no Brasil, e só a
equipe técnica da Tectop tem acesso a eles. Esses dados não são vendidos nem
compartilhados.

## Seus direitos

Conforme a LGPD, você pode pedir acesso, correção ou exclusão dos seus dados
pelos canais de atendimento em https://tectop.com.br.

---

## English summary

TopDesk sends device and session data **only to servers operated by Tectop
Tecnologia**: device ID and IP address; computer name, logged-in Windows user,
OS, CPU, memory and app version; periodic presence signals; session records
(who accessed which machine, source IP, type, start and end); file transfer
records (the folder, and names and sizes of up to 10 files); security alerts;
and license activation codes. Session content is encrypted between the two
machines, and the relay server only forwards it. No data is sent to RustDesk,
Purslane Tech or any other third party, except when a user opts in to
two-factor authentication via Telegram. Logs are kept for 90 days. Requests:
https://tectop.com.br.

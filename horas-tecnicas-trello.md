# TopDesk - itens de checklist para o Trello

Cole cada bloco de uma vez no campo "Adicionar um item". O Trello cria
uma linha por item.

OBSERVACAO SOBRE O FORMATO
    O Trello quebra o texto em itens a cada linha nova. Por isso o tempo
    vai na MESMA linha do item. Se voce preferir o tempo em duas linhas,
    coloque no campo de descricao do card, nao no item da checklist.

LEGENDA
    Horario preenchido  = confirmado por commit, data de arquivo ou log.
    Horario em branco   = nao ha registro do meu lado; preencha voce.
    Todos os horarios estao em horario local (o painel grava em UTC).


## CRIAR INSTALADOR

Levantar requisitos: nome, empresa, servidor e chave publica - Dia: 26/08/2026 Time: 09:30 - 10:00
Fork do RustDesk 1.4.9 em repositorio proprio - Dia: 26/08/2026 Time: 09:36 - 10:06
Converter a logo para os formatos de icone (ICO, mipmaps Android, macOS) - Dia: 26/08/2026 Time: 09:36 - 10:06
Aplicar identidade: nome e fabricante Tectop Tecnologia - Dia: 26/08/2026 Time: 09:36 - 10:06
Desativar os builds herdados do projeto original - Dia: 26/08/2026 Time: 10:06 - 10:21
Fixar servidor remoto.tectop.com.br e chave publica dentro do binario - Dia: 26/08/2026 Time: 11:20 - 11:36
Usar a marca no titulo do painel inicial - Dia: 26/08/2026 Time: 11:36 - 11:44
Ocultar o link "Powered by RustDesk" - Dia: 26/08/2026 Time: 11:44 - 11:49
Trocar o azul do tema pelo verde da marca - Dia: 26/08/2026 Time: 11:44 - 11:49
Renomear o programa para TopDesk - Dia: 26/08/2026 Time: 14:00 - 14:32
Internalizar o submodulo hbb_common, que a compilacao descartava - Dia: 26/08/2026 Time: __:__ - __:__
Corrigir a regra que descartava os icones no envio ao repositorio - Dia: 26/08/2026 Time: __:__ - __:__
Criar workflow de compilacao para Windows (MSI e EXE) - Dia: 26/08/2026 Time: __:__ - __:__
Compilar e baixar os instaladores - Dia: 26/08/2026 Time: __:__ - __:__
Testar instalacao silenciosa e elevada do MSI - Dia: 26/08/2026 Time: __:__ - __:__
Validar conexao contra o servidor proprio - Dia: 26/08/2026 Time: __:__ - __:__
Centralizar o titulo da marca no painel inicial - Dia: 27/08/2026 Time: 15:00 - 15:19
Criar workflow de compilacao para macOS (Apple Silicon e Intel) - Dia: 28/08/2026 Time: 11:52 - 12:55
Criar workflow de compilacao para Android (APK) - Dia: 28/08/2026 Time: 11:52 - 12:55


## CRIAR GPO

Publicar o MSI em compartilhamento lido pelas maquinas - Dia: __/__/2026 Time: __:__ - __:__
Criar GPO de instalacao de software atribuida ao computador - Dia: __/__/2026 Time: __:__ - __:__
Definir OU alvo e filtro de seguranca - Dia: __/__/2026 Time: __:__ - __:__
Criar GPO de remocao do RustDesk original - Dia: __/__/2026 Time: __:__ - __:__
Definir a ordem entre remover e instalar - Dia: __/__/2026 Time: __:__ - __:__
Documentar o procedimento para replicar nos demais clientes - Dia: __/__/2026 Time: __:__ - __:__


## VALIDAR GPO

Testar em maquina de laboratorio no datacenter - Dia: __/__/2026 Time: __:__ - __:__
Conferir aplicacao com gpresult - Dia: __/__/2026 Time: __:__ - __:__
Analisar o log do Windows Installer nas falhas - Dia: __/__/2026 Time: __:__ - __:__
Investigar nao aplicacao: Fast Startup, MS16-072 e modo sincrono - Dia: __/__/2026 Time: __:__ - __:__
Identificar a disputa do msiexec com a tarefa imediata da GPO de remocao - Dia: __/__/2026 Time: __:__ - __:__
Desvincular a GPO conflitante e revalidar - Dia: __/__/2026 Time: __:__ - __:__
Confirmar instalacao apos reinicio - Dia: __/__/2026 Time: __:__ - __:__
Registrar o resultado do teste - Dia: __/__/2026 Time: __:__ - __:__


## IMPLEMENTAR GPO

Implantar em tectop.local - Dia: __/__/2026 Time: __:__ - __:__
Implantar em amp.local - Dia: __/__/2026 Time: __:__ - __:__
Implantar em costaveras.local - Dia: __/__/2026 Time: __:__ - __:__
Implantar em grupoventura.net - Dia: __/__/2026 Time: __:__ - __:__
Acompanhar as primeiras maquinas de cada dominio - Dia: __/__/2026 Time: __:__ - __:__
Conferir as maquinas aparecendo no painel - Dia: __/__/2026 Time: __:__ - __:__
Tratar excecoes e maquinas que nao aplicaram - Dia: __/__/2026 Time: __:__ - __:__


## PAINEL DE GERENCIAMENTO

Levantar a necessidade: ver quem acessa quem e suspender quando preciso - Dia: 27/08/2026 Time: 17:16 - 17:40
Estudar o protocolo do cliente para nao precisar alterar o aplicativo - Dia: 27/08/2026 Time: 17:40 - 18:30
Desenvolver o painel em Python, sem dependencia externa - Dia: 27/08/2026 Time: __:__ - __:__
Tela de sessoes ao vivo, historico e inventario das maquinas - Dia: 27/08/2026 Time: __:__ - __:__
Publicar em Docker no servidor - Dia: 28/08/2026 Time: 09:30 - 10:06
Acao de derrubar sessao em andamento - Dia: 28/08/2026 Time: __:__ - __:__
Bloqueio de entrada e de saida por maquina - Dia: 28/08/2026 Time: __:__ - __:__
Modelo de licenca com prazo de 5, 30, 90 e 365 dias - Dia: 28/08/2026 Time: __:__ - __:__
Geracao de token e pagina publica de ativacao - Dia: 28/08/2026 Time: __:__ - __:__
Modo observando e modo aplicando - Dia: 28/08/2026 Time: __:__ - __:__
Autenticacao por token e limite de tentativas - Dia: 28/08/2026 Time: __:__ - __:__
Corrigir bloqueio que nao liberava ao desbloquear - Dia: __/__/2026 Time: __:__ - __:__
Tratamento de erro no painel para falha nao ficar silenciosa - Dia: 31/08/2026 Time: 17:10 - 17:28


## AGENDAR SINCRONISMO DO AD

Definir o modelo: maquina do AD autorizada, demais dependem de licenca - Dia: 28/08/2026 Time: __:__ - __:__
Importar o AD de amp.local - Dia: 28/08/2026 Time: 10:20 - 10:40
Importar o AD de costaveras.local - Dia: 28/08/2026 Time: 10:40 - 10:55
Criar script de exportacao do AD via ADSI, sem exigir RSAT - Dia: 31/08/2026 Time: 15:30 - 16:20
Adicionar log e validacao do painel antes de varrer o AD - Dia: 31/08/2026 Time: 16:20 - 16:49
Criar token restrito, que apenas importa lista de AD - Dia: 31/08/2026 Time: 16:49 - 17:01
Criar versao agendada com endereco e token ja embutidos - Dia: 31/08/2026 Time: 16:49 - 17:01
Criar wrapper para caminho de rede, que o PowerShell recusa como SYSTEM - Dia: 31/08/2026 Time: 17:40 - 17:46
Copiar os arquivos para o NETLOGON do dominio - Dia: 31/08/2026 Time: 17:20 - 17:30
Criar a tarefa agendada diaria executando como SYSTEM - Dia: 31/08/2026 Time: 17:30 - 17:45
Corrigir os nomes de arquivo alterados no download - Dia: 31/08/2026 Time: 17:45 - 17:47
Testar a execucao e conferir o log - Dia: 31/08/2026 Time: 17:47 - 17:50
Validar a importacao das 428 maquinas no painel - Dia: 31/08/2026 Time: 17:50 - 18:00
Replicar nos demais dominios - Dia: __/__/2026 Time: __:__ - __:__


## PENDENTE - NAO EXECUTADO

Compilar e testar a versao de macOS - Dia: __/__/2026 Time: __:__ - __:__
Compilar e testar o APK de Android - Dia: __/__/2026 Time: __:__ - __:__
Bloqueio dentro do aplicativo, com pop-up de token - Dia: __/__/2026 Time: __:__ - __:__
Separar dominio proprio de dominio de cliente no painel - Dia: __/__/2026 Time: __:__ - __:__

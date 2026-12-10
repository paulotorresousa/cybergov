# Autenticação do painel CyberGov

O dashboard exige login antes de liberar inventário, métricas, vulnerabilidades, incidentes e automações. Usuários e hashes de senha ficam no PostgreSQL; a API cria uma sessão opaca e envia ao navegador apenas um cookie `HttpOnly`, `SameSite=Strict`. Credenciais humanas não ficam em variáveis de ambiente, argumentos, `localStorage` ou `sessionStorage`.

Senhas não são criptografadas de forma reversível. O CyberGov armazena somente um hash `scrypt` com salt, adequado para verificação e não para recuperação do valor original. Criptografia reversível permanece restrita às credenciais técnicas que a aplicação realmente precisa reutilizar, como a conta do conector LDAPS.

## Primeiro acesso pela interface

O instalador gera um código aleatório de alta entropia, grava somente seu digest no PostgreSQL e mostra o valor uma única vez na saída da instalação. O código expira em 30 minutos, aceita no máximo cinco tentativas e é consumido no primeiro cadastro concluído.

Ao abrir o painel sem administradores, a tela de ativação solicita:

- o código temporário;
- o nome do primeiro administrador;
- a senha e sua confirmação.

Depois do cadastro, a rota de ativação permanece fechada porque já existe um administrador. Não há conta padrão, senha padrão nem regra de “primeiro visitante vira administrador”. A configuração inicial exige HTTPS; a exceção para HTTP deve ser habilitada explicitamente apenas em ambiente temporário isolado.

## Controles implementados

- sessão revogável no PostgreSQL, encerrada após uma hora sem interação humana e com limite absoluto padrão de oito horas;
- cookie inacessível ao JavaScript e restrito ao mesmo site;
- token CSRF vinculado à sessão para operações de alteração;
- limite de cinco falhas por usuário e origem em quinze minutos;
- mensagens de erro que não revelam se o usuário ou a senha estava incorreto;
- logout que revoga a sessão no servidor;
- reset ou desativação de usuário que revoga todas as suas sessões;
- troca da própria senha pela interface, exigindo a senha atual e encerrando todas as sessões;
- ações manuais de identidade auditadas com o usuário autenticado;
- cabeçalhos contra enquadramento, detecção indevida de conteúdo e vazamento de referência.

## Variáveis

```dotenv
CYBERGOV_SESSION_SECONDS=28800
CYBERGOV_SESSION_IDLE_SECONDS=3600
CYBERGOV_COOKIE_SECURE=false
CYBERGOV_ALLOW_INSECURE_AUTH_SETUP=false
```

Em HTTPS, defina `CYBERGOV_COOKIE_SECURE=true`. `CYBERGOV_SESSION_SECONDS` é o limite absoluto, restrito internamente entre quinze minutos e doze horas. `CYBERGOV_SESSION_IDLE_SECONDS` encerra a sessão após inatividade e nunca pode superar o limite absoluto. Consultas automáticas do painel não renovam a janela de inatividade; somente interação do usuário comunicada com sessão e CSRF válidos.

Não adicione usuário, senha, código de ativação ou hash ao `.env`. Nunca grave credenciais ou hashes no vault do projeto.

## Gestão normal pela interface

O botão **Conta e senha**, no rodapé do menu, permite que o usuário autenticado troque a própria senha. A senha atual é obrigatória; reutilização da mesma senha é recusada. Depois da alteração, todas as sessões são revogadas e o login precisa ser feito novamente.

## Recuperação administrativa excepcional

Os comandos abaixo permanecem apenas como mecanismo de recuperação pelo operador da infraestrutura quando o painel não pode ser acessado. Eles não fazem parte do fluxo normal do usuário final.

```bash
docker compose exec api python manage_admin.py list-admins
docker compose exec api python manage_admin.py issue-setup-code
docker compose exec api python manage_admin.py reset-password
docker compose exec api python manage_admin.py disable-admin
docker compose exec api python manage_admin.py enable-admin
```

Todos os comandos que alteram uma conta pedem o usuário interativamente. Criação e reset também leem a senha com entrada oculta. O último administrador ativo não pode ser desativado.

## Limite atual

Esta etapa suporta múltiplas contas administrativas identificáveis, mas ainda possui um único papel. Papéis distintos, permissões por função, MFA, recuperação de acesso e integração com o Active Directory para login no próprio CyberGov permanecem como evolução posterior. Não habilite automações destrutivas fora do laboratório antes de HTTPS e autorização por função.

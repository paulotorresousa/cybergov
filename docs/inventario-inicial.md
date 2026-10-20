# Inventário inicial de ativos e serviços

| ID | Ativo | Função | Criticidade | Responsável | Porta/serviço | Dependências |
|---|---|---|---|---|---|---|
| AT-01 | Portal acadêmico | Acesso fictício de alunos e professores | Alta | Aplicações | HTTP 80 interno / 8081 externo | API acadêmica |
| AT-02 | API acadêmica | Cursos, turmas e situação dos serviços | Crítica | Aplicações | HTTP 8000 interno | PostgreSQL |
| AT-03 | PostgreSQL | Dados acadêmicos fictícios | Crítica | Banco de Dados | TCP 5432 interno | Volume persistente |
| AT-04 | Servidor Docker | Hospedagem do laboratório | Alta | Infraestrutura | SSH restrito | VM e Docker Engine |

Nenhum dado real de aluno, professor ou instituição é processado neste laboratório.

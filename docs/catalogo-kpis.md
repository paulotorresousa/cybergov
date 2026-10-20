# Catálogo inicial de KPIs

| Indicador | Objetivo | Fórmula | Fonte | Frequência | Meta | Responsável |
|---|---|---|---|---|---|---|
| Disponibilidade dos serviços | Garantir continuidade | `avg_over_time(probe_success[periodo]) * 100` | Blackbox Exporter | 15 s | >= 99,5% | Infraestrutura |
| Latência média | Controlar desempenho | Média de `probe_duration_seconds` | Blackbox Exporter | 15 s | < 300 ms | Aplicações |
| Taxa de erros HTTP | Medir qualidade | Respostas 5xx / requisições * 100 | API | 1 min | < 1% | Aplicações |
| Utilização de CPU | Evitar saturação | 100 - percentual ocioso | Node Exporter | 15 s | < 80% | Infraestrutura |
| Utilização de memória | Evitar esgotamento | Memória usada / total * 100 | Node Exporter | 15 s | < 80% | Infraestrutura |

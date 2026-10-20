# Como contribuir com o CyberGov

## Primeiros passos

1. Faça um fork ou clone o repositório.
2. Copie `.env.example` para `.env` e use credenciais próprias.
3. Crie uma branch para a mudança: `git switch -c feature/nome-da-mudanca`.
4. Execute os testes antes de abrir um pull request.

## Validação local

```bash
python3 -m unittest discover -s tests -v
node --check portal/app.js
node tests/validate_ui.cjs
```

Alguns testes de integração da API dependem das bibliotecas Python do projeto e de serviços externos disponíveis no ambiente.

## Segurança e dados locais

- Nunca envie `.env`, tokens, senhas, chaves privadas ou códigos de matrícula.
- Não publique certificados gerados para um ambiente real.
- Não versione IPs, hostnames, inventários, achados ou dados de agentes reais.
- Use somente ativos próprios ou explicitamente autorizados nos testes.
- Ausência de dados deve aparecer como estado desconhecido, nunca como ausência de risco.

## Pull requests

Explique o objetivo, os componentes alterados, como a mudança foi validada e qualquer limitação conhecida. Alterações visuais devem incluir uma captura sem credenciais ou dados sensíveis.

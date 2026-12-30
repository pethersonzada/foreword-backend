# Instruções para agentes

## Repositório

Backend e operações privadas Oracle. Não executar swap, infra-v1, deploy, alterar guardas ou reiniciar serviços como parte de uma mudança de nomes.

## Trabalho e Git

- Inspecionar README, arquitetura, issues, branch existente e alterações do usuário; não reverter trabalho alheio. Seguir a política de PR/branch do projeto, manter no máximo uma branch de trabalho quando aplicável; commits substantivos em português sem prefixos convencionais; identidade do proprietário, sem bots, sem force-push e sem reescrever histórico. Não fabricar commits para atingir contagem.
- Executar lint, testes, build e CI aplicáveis ao SHA exato; não declarar conclusão sem evidências. Preservar gates e dependências de workflows reutilizáveis.
- Não implantar, publicar release, trocar chave, revogar credencial ou remover dados como efeito colateral de refatoração. Exigir autorização de publicação e gates aprovados.

## Credenciais e releases

- Ler [Credenciais, assinatura e publicação](docs/credenciais-e-publicacao.md) antes de alterar workflows, secrets, assinatura ou release; seguir o README para comandos de operação.
- Prefixo de GitHub Actions: `FOREWORD_`. Secrets contêm valores privados; Variables contêm metadados públicos, inclusive SHA-256 quando aplicável. Preservar escopo de environment. Nunca imprimir, versionar, compartilhar ou enviar credenciais em chat; nomes e fingerprints públicos podem ser documentados.
- Manter aliases legados durante migração; não remover antes do backup recuperável e da validação do fluxo canônico. Não gerar novo keystore se o original é recuperável.
- Preservar dados de usuários, assinatura, package, versão crescente e canal; verificar instalação/atualização e checksum antes de publicação. A VM de produção não é ambiente de testes.

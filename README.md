# Foreword Backend

API privada FastAPI e PostgreSQL para contas, sessões, provedores BYOK, roteiros, projetos, filas de produção, renderização e recuperação de tarefas.

## Estado do código

A árvore da main recupera a API em operação na Oracle (cinema-production-v1). O diretório ativo usa o candidato a5887a32 com correções posteriores já preservadas no histórico. Os arquivos da API foram comparados pelo hash Git: app.py corresponde a c98d400, ai_multi.py, jobs.py e production.py correspondem a 13ac11d. google_oidc.py permanece no candidato a5887a32. As migrações 001–008 e os módulos da API e renderização são recuperados dos commits preservados; nenhuma migração foi aplicada.

Não integra o Operator Gateway, a migração OAuth pendente, nem a entrega administrativa de APK; esses candidatos continuam no histórico e exigem revisão específica. Os workflows administrativos existentes seguem protegidos. Não realizar deploy nem reiniciar serviços automaticamente a partir desta main.

## Ambiente local isolado

- Use Python 3.10+, ambiente virtual e pip install -r requirements.txt.
- Use exclusivamente PostgreSQL de teste, fora da infraestrutura produtiva.
- Aplique 001–008 em ordem a um banco novo e atribua uma conta runtime sem privilégios administrativos, conforme os testes de integração.
- Configure DATABASE_URL, BYOK_MASTER_KEY (32 bytes codificados em Base64), OWNER_TOKEN e APP_ORIGINS apenas no ambiente; não grave segredos no Git.
- Execute uvicorn app:app localmente. /health e /ready são verificações públicas; os recursos privados exigem sessão válida, não o token de convite.
- O workflow Backend source checks usa somente credenciais descartáveis, banco novo por teste e provedores simulados; não publica ou altera produção.

Os testes de renderização unitários validam contratos e mídia sintética. A homologação Android com geração, reprodução e exportação real é separada.
A configuração de modelos Google na produção e a assinatura Android exigem procedimentos próprios; não usar este README como autorização administrativa.

Para publicação, siga SECURITY.md e os procedimentos protegidos em deploy/OPS.md. Preserve backups e cadeia de recuperação. Nunca exponha tokens ou chaves.


## Operação de release e recuperação

O backend não publica APK. Android é distribuído exclusivamente pelo publicador restrito na Oracle, conforme o [README do frontend](https://github.com/pethersonzada/foreword-frontend#publicação-e-homologação). O workflow `oracle-ops.yml` executa operações específicas de infraestrutura, não é o publicador Android. `FOREWORD_VM_OPS_SSH_KEY` e `FOREWORD_VM_OPS_KNOWN_HOSTS` autenticam o transporte administrativo; não trocar sem validar acesso sucessor e preservar rollback. Manter cópia cifrada dos originais, configurações de produção, credenciais revogáveis e backup do PostgreSQL com ensaio de restauração. Não publicar segredos, não usar credenciais de Android para administrar o backend.

## Credenciais e continuidade de publicação

Consulte [o procedimento de credenciais e recuperação](docs/credenciais-e-publicacao.md) e [AGENTS.md](AGENTS.md) antes de publicar ou migrar nomes de Secrets/Variables. Referências legadas permanecem compatíveis durante a transição. Nenhuma troca de chave ou remoção de credenciais faz parte da padronização de nomes.

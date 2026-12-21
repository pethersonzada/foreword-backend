# Migração compatível do Foreword

O cliente Google existente, secret, identidades de conta, package ID Android,
App Links, deep links, sessões, paths e nome de unidade preexistentes são
mantidos. Não renomear usuários de serviço ou diretórios persistentes durante
esta alteração. A descrição da unidade muda para Foreword API; seus limites,
comandos e identificadores permanecem iguais.

## Ordem segura de implantação

1. Confirme os dois domínios no mesmo projeto Vercel: o domínio Foreword e o
   domínio legado. Mantenha o callback legado servido como página independente,
   não redirecione para outra origem e não remova a associação Android.
2. Revise e implante a versão candidata do backend com `app_origins.py`,
   `google_oidc.py` e `app.py` juntos. Preserve a configuração existente de
   `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` e
   `APP_ORIGINS`. Nenhuma migração do banco é necessária.
3. No cliente OAuth web existente do Google (não crie um cliente novo), mantenha
   `https://ai-video-creator-pearl.vercel.app/oauth-google.html` nos URIs de
   retorno autorizados e adicione exatamente
   `https://foreword.vercel.app/oauth-google.html`. Se necessário, revise a
   origem JavaScript autorizada/identidade exibida no mesmo projeto Google.
   Não registre wildcards ou outros domínios de preview.
4. Somente após confirmar o cadastro acima, configure no ambiente protegido do
   backend `GOOGLE_FOREWORD_REDIRECT_URI=https://foreword.vercel.app/oauth-google.html`
   e recarregue a API pelo procedimento administrativo revisado. Não exponha
   credentials em logs, linha de comando ou Git.
5. Confirme os dois preflights CORS e o status Google por origem. Sem a variável
   adicional, a origem Foreword recebe Google desabilitado e o Android/legado
   permanece funcional. Origens não autorizadas continuam recusadas.
6. Com conta de teste autorizada, execute login e retorno no mesmo domínio
   Foreword, recuperação de sessão, vínculo/desvínculo e callback legado
   Android. Verifique isolamento de contas e que o estado consumido não pode
   ser reutilizado. Só então considere concluída a homologação OAuth real.

A seleção do callback utiliza o cabeçalho Origin do cliente, com URI exata do
servidor. O hash do estado OAuth inclui a URI nova, evitando concluir a
transação no callback errado; o hash legado permanece idêntico para preservar
transações já abertas. PKCE, nonce e validação do ID token continuam ativos.
A prova do navegador não é transferida entre origens.

## Rollback

Remova apenas a variável adicional da origem Foreword e recarregue a API
pelo procedimento revisado. A nova origem desabilita o Google até reativação;
o cliente e redirect legados continuam válidos. Transações Foreword pendentes
expiram em cinco minutos e podem ser reiniciadas após reativação. Reverter o
código deve preservar a mesma conta Google, o armazenamento, a chave Android
e os dois domínios. Não remova o callback legado do provedor durante rollback.

## Verificação automatizada

`python -m unittest discover -s tests -p 'test_google*.py' -v` executa
fixtures locais sem enviar credenciais, sem PostgreSQL real e sem chamadas
reais ao Google. Os testes incluem a roteirização FastAPI/CORS, PKCE/nonce,
consumo de estado, callbacks cruzados/isolamento da prova e compatibilidade
com transações antigas. Essa etapa não substitui o login real autorizado.

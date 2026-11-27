# SENTINEL AI – DIGITAL FORENSICS

Aplicação web de triagem e análise forense digital, executada no navegador.

## Requisitos
- Navegador moderno com ES Modules, IndexedDB e Web Crypto.
- Servidor HTTP local (não abra `index.html` diretamente via `file://`).

## Execução local
Na pasta do projeto:
```bash
python -m http.server 8000
```
Abra `http://localhost:8000`.

Alternativa: extensão Live Server do VS Code.

## Primeiro uso
1. Clique em **Acessar a plataforma**.
2. Crie conta local com usuário, e-mail e senha com pelo menos 10 caracteres, letras e números.
3. Clique em **Carregar Caso Simulado**.
4. Examine o score, os achados e a cronologia.
5. Exporte o relatório PDF ou backup JSON.

## Formatos de ingestão
- JSON: array de objetos ou `{ "events": [...] }`.
- CSV: cabeçalho com campos como `timestamp,user,ip,host,event,status,target`.
- LOG/TXT: registros chave=valor, por exemplo:
  `2026-11-27T02:14:00Z user=admin ip=10.0.0.8 event=login status=failed host=WS-01`

Campos normalizados: timestamp, actor/user, ip, host, eventType, status, target e rawLine.

## Módulos
- `js/auth.js`: autenticação local com PBKDF2-HMAC-SHA-256 e salt aleatório.
- `js/storage.js`: IndexedDB versionado, auditoria com hash SHA-256 e backup.
- `js/ingestion.js`: parsing JSON/CSV/log/texto.
- `js/forensics-engine.js`: regras determinísticas e heurísticas.
- `js/risk-engine.js`: pesos, severidade e score agregado.
- `js/report-pdf.js`: jsPDF opcional e fallback de impressão.
- `js/ui.js`: renderização segura da interface.
- `js/app.js`: orquestração.

## Google Identity Services
O botão Google simulado é explicitamente demonstrativo. Para login Google real:
1. Crie OAuth Client ID do tipo Web application no Google Cloud Console.
2. Cadastre as origens JavaScript autorizadas (ex.: `https://seu-dominio.vercel.app`).
3. Coloque o Client ID em `js/config.js`.
4. Implemente backend HTTPS para validar o ID token (`aud`, `iss`, `exp`, assinatura) e criar sessão própria.
5. Substitua `googleCredentialLogin` em `js/auth.js` por chamada a esse backend. Não confie em token recebido no cliente sem validação de servidor.

O cliente não pode proteger adequadamente credenciais ou sessões de um serviço multiusuário. Para produção, use backend com autenticação gerenciada (Supabase Auth/Firebase Auth) e regras de autorização.

## Persistência e limitações
IndexedDB é local ao perfil/navegador/dispositivo. Não sincroniza usuários, investigações ou evidências entre visitantes. Limpar dados do navegador pode remover os registros. O backup JSON deve ser tratado como dado sensível.

A aplicação é uma ferramenta de triagem. A integridade do log não pode ser atestada apenas por hash calculado após a importação. Para cadeia de custódia, preserve mídia original, registre hash na aquisição, controle acesso, timezone, ferramenta/versão, operador e horários de coleta.

## Publicação
### GitHub Pages
GitHub Pages hospeda conteúdo estático; não fornece backend nem banco compartilhado.
```bash
git init
git add .
git commit -m "Publica SENTINEL AI"
git branch -M main
git remote add origin https://github.com/SEU-USUARIO/sentinel-ai.git
git push -u origin main
```
No repositório: **Settings → Pages → Deploy from a branch → main → /(root) → Save**. Aguarde o endereço indicado pelo GitHub. Mantenha caminhos relativos (`./css/...`, `./js/...`) para suportar subdiretórios.

### Vercel
1. Envie o projeto ao GitHub.
2. Entre em Vercel e importe o repositório.
3. Framework preset: Other; Build Command vazio; Output Directory `.`.
4. Deploy. A Vercel fornece HTTPS automaticamente.

### Netlify
1. Importe o repositório no Netlify.
2. Build command vazio; publish directory `.`.
3. Deploy e confirme HTTPS.

## Produção multiusuário
Para compartilhar investigações, conecte a aplicação a um backend. Opções: Supabase (Auth + Postgres + RLS + Storage) ou Firebase (Authentication + Firestore/Storage). Defina isolamento por organização/caso, autorização por função, trilha de auditoria append-only, retenção e criptografia. Nunca exponha service-role keys no frontend.

## Checklist de validação
- [ ] Tela inicial carrega sem erro no console.
- [ ] Cadastro local valida e-mail, usuário único e senha.
- [ ] Login por e-mail e por usuário funciona.
- [ ] Logout bloqueia o workspace.
- [ ] Login Google real só é anunciado após backend de validação.
- [ ] Importação JSON/CSV/LOG/TXT funciona.
- [ ] Caso simulado gera eventos e achados.
- [ ] Filtros de cronologia funcionam.
- [ ] Score e justificativas aparecem.
- [ ] Histórico reabre e exclui casos.
- [ ] PDF abre impressão ou baixa arquivo.
- [ ] Backup exporta e importa.
- [ ] Testes repetidos em outro navegador confirmam que o banco é local e isolado.

## Aviso de segurança
Este protótipo não deve ser usado como sistema de autenticação corporativa ou repositório de evidências sensíveis sem backend, controles de acesso, revisão de segurança, testes e política de retenção.

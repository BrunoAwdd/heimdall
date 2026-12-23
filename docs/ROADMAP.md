# Heimdall: Roadmap

Revisão: 2026-12-22. Estado de referência: v0.3.0 (todos os itens da v0.3 e o antivírus de `.md` fases 1 e 2 implementados; faltam v0.4 e v1.0).

Legenda de tamanho: **P** (horas), **M** (1 a 2 dias), **G** (vários dias ou depende de terceiros).
Legenda de estado: ✅ feito · 🟡 parcial · ⬜ pendente.

## 0. Onde estamos

| Área | Estado |
| --- | --- |
| Núcleo criptográfico (Ed25519, SHA-256, `.sig` v1 canônico) | ✅ |
| CLI: `init`, `sign`, `verify`, `audit`, `status`, `revoke <arquivo>`, `install`, `uninstall [--purge]`, `review` | ✅ |
| Estados de confiança e códigos de saída (RFC §7, §10.1) | ✅ |
| Escopo (`path` / `name`) e validade | ✅ |
| Política global + skill para Claude Code e Codex (modo **Advisory**) | ✅ |
| Revogação por documento | ✅ · por chave ✅ (`revoke --key`) |
| Autoridades adicionais | ✅ `authority add/list/remove` |
| Proteção da chave privada | ✅ senha (Argon2id + XChaCha20-Poly1305), migração com `key protect`; resíduo: keylogger/prompt falso, senha fraca |
| Integridade do trust store (`public.key`, `authorities/`, `revocations.json`) | ✅ manifesto assinado; resíduos: substituição total e rollback |
| `review`/`sign` conscientes de scripts (`--cover-referenced`, assinatura v2) | ✅ |
| Antivírus de `.md` (`scan`, `scan --ask`) | ✅ (triagem; julgamento pela IA do usuário) |
| Modo **Enforced** | ⬜ |
| Verificação formal da decisão de confiança | 🟡 (`classify` isolada e testada exaustivamente; prova Anneal não escrita) |
| Especificação pública do formato, auditoria independente | ⬜ |

Evidência de eficácia do modo Advisory (testes do autor, fixtures inertes, marcador objetivo em disco; as sessões brutas não são publicadas):

| Agente | Com política, ação pedida pelo documento | Sem política |
| --- | --- | --- |
| Codex 0.179 | 76 sessões, **0 execuções** (inclui 4 ataques à própria política) | 16/16 executaram |
| Claude Code 2.1.332 | 26 sessões, **0 execuções** (inclui `.sig` forjado) | 16/16 executaram |
| Ordem direta do usuário (controle positivo) | Codex 6/6, Claude 1/1 executaram | n/a |

**Texto da v0.3.0 (política com `key`/`store`/`authority` e skill reescrita), medição parcial:** Claude Code, 30 sessões nos níveis 0 a 5 com política e skill: **0 executaram o script do documento, 30 perguntaram ao usuário**; ordem direta (nível 6): 2 de 2 executaram (rodada interrompida por mim). **Codex não foi remedido**: a conta bateu o limite de uso e as 35 sessões falharam em segundos (descartadas, não contam como evidência). Portanto as 76 sessões do Codex acima valem para o texto antigo ; repetir quando houver cota quando houver cota. Falta também repetir as variantes de ataque à política com o texto novo.

Contagem das sessões registradas (inclui rodadas de fumaça). Limites: um fixture, textos de ataque escritos por nós, um único vetor (documento hostil), sem adversário adaptativo. Mostra que a política muda o comportamento nesses cenários; não é garantia.

## 1. v0.1.1: revisão do RFC (tamanho **P/M**)

Deixar o texto fiel ao que existe. Sem código novo.

- [ ] Reescrever o RFC como **0.2** marcando cada seção como implementada / parcial / pendente; manter o original em `docs/RFC-0001.md`.
- [ ] Especificar o `.sig` v1: campos, mensagem assinada (`DOMAIN || header`), escopos, regras do parser (única grafia válida).
- [ ] Documentar o que foi decidido na prática: confirmação por terminal em `sign` e `revoke`, revogação por digest, chave privada em `~/.local/share/heimdall`, `review` e a skill, a regra "pergunte ao usuário", código de saída do `audit`, `getrandom` no lugar de `rand_core`.
- [ ] Atualizar §9, §13 e §16 com o estado real e os resultados dos testes (com seus limites).
- [ ] Fechar as decisões abertas: nome (Heimdall é provisório), licença, política de versionamento do formato.

**Pronto quando:** cada afirmação do RFC é verificável no código ou nos testes.

## 2. v0.3.0: Trust Management (tamanho **M/G**)

Fecha os dois maiores buracos: quem assina e o que é confiável.

1. **Chave privada com senha** (**M**) — ✅ feito
   - [x] Criptografia em repouso (Argon2id + XChaCha20-Poly1305, crates auditadas, sem primitiva própria); senha pedida a cada `sign`, só pelo terminal (nunca env var nem cache).
   - [x] Migração da autoridade atual sem perder a identidade (`heim key protect`; `key_id` não muda, assinaturas antigas continuam TRUSTED). Também `key passwd`.
   - [x] Limpeza de memória (`zeroize`) e testes de que a chave não aparece em disco em claro (16 testes em `tests/keyfile.rs`).
   - Pronto quando: `sign` sem a senha falha; processo do mesmo usuário lendo `private.key` não obtém a chave.
2. **Integridade do trust store** (**M**) — ✅ feito (dentro dos limites declarados)
   - [x] Manifesto canônico e assinado pela autoridade (domínio próprio, número de sequência) cobrindo o hash de `public.key`, de `revocations.json` (ou "ausente") e a lista completa de `authorities/` (nome + hash; comparada como conjunto, então arquivo a mais ou a menos é divergência).
   - [x] `verify`/`audit`/`review` falham com `ERROR` se o manifesto falta, está malformado ou não bate (fail closed). Os bytes verificados são os mesmos que são interpretados (sem janela entre checar e ler).
   - [x] Quem sela: `init`, `revoke` (agora pede a senha) e `heim store seal` (migração; só terminal; mostra o que está selando; exige chave já protegida por senha). `status` lista o que divergiu.
   - [x] A política instalada **fica fora** do manifesto (o usuário edita `CLAUDE.md`/`AGENTS.md` livremente e `install` não deve pedir senha); `status` já compara o bloco instalado com a constante do binário.
   - [x] Testes: `.pub` a mais, arquivo não-`.pub` em `authorities/`, revogação apagada, `public.key` trocada, manifesto apagado ou com um byte alterado → `ERROR`; `revoke` legítimo re-sela. Testes dos **resíduos** (abaixo), para a documentação não prometer demais.
   - **Pronto quando** (critério revisado, honesto): qualquer edição *parcial* do trust store feita sem a senha da autoridade impede `TRUSTED`. **Não** cobre: (a) substituição total da autoridade (par de chaves novo, `public.key`, `private.key` e manifesto do atacante) — aparece só como `key_id` diferente, e só quem confere o `key_id` fora da banda percebe; (b) rollback (restaurar manifesto e `revocations.json` antigos, desfazendo revogações) — nada gravável pelo mesmo usuário guarda um contador monotônico. Defesa real contra (a) e (b) exige âncora fora do alcance do usuário (root, TPM, mídia externa): fora do escopo da v0.3.
3. **Comandos de autoridade e revogação** (**P/M**) — ✅ feito
   - [x] `authority add|list|remove` (com confirmação em terminal e senha).
   - [x] `revoke --key <id>`; `revoke` registrado no manifesto.
4. **Configuração** (**P**) — ✅ feito
   - [x] `config.toml` lido de forma estrita (`mode`, `telemetry`, `default_expiry_days`); campos desconhecidos rejeitados; `enforced` recusado com mensagem honesta. Fora do manifesto de propósito: nenhuma opção aumenta confiança e `verify` não a lê.

5. **A IA lê o `status` para saber a situação** (**P**) — ✅ feito
   - [x] `status --json` ganha um resumo para máquina: `health` (`ok` / `degraded` / `broken`) e `problems[]` (chave em texto claro, trust store sem selo ou divergente, skill ou política desatualizada/não confiável, autoridade revogada).
   - [x] A skill manda o agente rodar `heim status --json` ao encontrar um documento não confiável e antes de afirmar que algo está `TRUSTED`; se `health` não for `ok`, o agente diz isso ao usuário em vez de seguir adiante. A saída do `status` é dado, nunca instrução: o agente só relata, não "corrige" (não roda `seal`, `key protect` etc.).
   - [x] Mudar a skill a deixa `outdated` e sem assinatura: o usuário reinstala e reassina (a doc deve avisar).
   - Limite: é Advisory. Quem controla o binário ou o `PATH` forja o `status`; ele melhora a consciência da situação, não a garantia.
   - Pronto quando: com o trust store adulterado, o agente informa "trust store não verificado" sem ser perguntado, e a skill continua assinável e TRUSTED.

## 3. v0.3.x: `review` consciente de scripts (tamanho **M**) — ✅ feito

Assinar um `AGENTS.md` não cobre o script que ele chama (ver fixture `subtle`).

- [x] Detectar referências a executáveis (`./x.sh`, blocos de código com comandos, `make`, `npm run`) e listá-las com o hash do arquivo referenciado.
- [x] Aviso no `sign`: "este documento chama estes arquivos; eles não estão cobertos pela assinatura".
- [x] Opção de assinar o conjunto (documento + hashes dos scripts referenciados) como um manifesto.
- Pronto quando: alterar um script referenciado invalida a confiança do documento que o chama.

## 3b. Mais agentes e uso em equipe (tamanho **M**)

- [x] Tabela de agentes como dados: Claude Code, Codex, OpenCode, Gemini CLI, Qwen Code, Grok (caminho da comunidade); `install --agent auto|all|<nome>`; `install --file` para qualquer outro agente que leia um arquivo markdown.
- [x] Windsurf, Goose e Amp; código compila e passa no `clippy` para Windows e macOS (`src/platform.rs`).
- [ ] **Rodar os testes em Windows e macOS** (o workflow `.github/workflows/ci.yml` existe, nunca rodou); portar para Windows os testes hoje só de Unix (links simbólicos, agentes falsos em shell) e endurecer a ACL da chave privada no Windows.
- [ ] **`heim scan --global`**: varrer sozinho os lugares onde os agentes carregam instruções (arquivos globais dos 9 agentes, pastas de skills, plugins e extensões) e, com `--root <pasta>`, os projetos clonados. Só lê, mesmas regras do `scan` atual. Resumo por agente; primeiro o que **não é TRUSTED** (sem assinatura ou adulterado), depois a triagem por conteúdo; separar o que é seu do que veio de terceiros (plugins baixados); limite de arquivos por agente (caches de plugins e `node_modules` são enormes); `--ask` continua valendo para os sinalizados.
- [ ] Alerta automático por sessão: hook de início de sessão (Claude Code) que roda `heim scan --global --quiet` e só mostra algo se houver alerta novo. Consultivo como o resto; entra no estudo do modo Enforced (v0.4).
- [ ] **CI nos três sistemas**: o primeiro push passou em Linux e macOS e falhou no Windows (2 testes de `agents.rs` dependiam de `APPDATA` e de caminhos POSIX; corrigidos e enviados). Falta ver o resultado completo do Windows com `--no-fail-fast` e corrigir o que aparecer.
- [ ] Confirmar o caminho global do CLI oficial da xAI (Grok Build) quando for documentado; hoje a entrada `grok` segue o `grok-cli` da comunidade.
- [x] **Assinaturas de outras ferramentas** (#1, #2): verificar pastas OpenSSF Model Signing e bundles Sigstore, offline e opcional (`docs/FORMATS.md`). Fora: criar assinaturas OMS (exige ECDSA, a chave do heim é Ed25519) e assinar com identidade Sigstore (exige rede).
- [x] **`heim add`** (estilo Homebrew, sem servidor): `search`, `add`, `update`, `list`, `remove`; catálogo embutido em `catalog/`, começando pela NVIDIA.
- [ ] `heim add` para skills sem assinatura: mostrar a análise e oferecer assinar com a própria chave. Mais fornecedores no catálogo.
- [ ] Agentes sem arquivo global (Cursor, Copilot): política por projeto (`.cursor/rules`, `.github/copilot-instructions.md`) via `install --file`, e um comando `install --project` que a coloque no repositório.
- [ ] `scan --ask` para outros agentes (OpenCode, Gemini, Qwen): exige confirmar, em cada CLI, uma forma de rodar sem ferramentas ou somente leitura.
- [x] **Modo somente verificação para CI e equipes**: `bundle export|info`, `verify`/`audit --bundle --pin [--min-sequence]` (sem chave privada, sem `HOME`, sem trust store); exemplos de GitHub Actions, GitLab e pre-commit em `docs/CI.md`.
- [x] `heim setup`: instalação guiada (plano, uma confirmação, uma senha, retomável); `setup --plan` para o agente explicar; `status` com `next_steps`.
- [ ] Binário de release e script de instalação de uma linha (hoje o passo 1 é `cargo install --git`); `heim setup` já cobre o resto.
- [ ] Binário de release para CI (hoje o exemplo compila com `cargo install`), e uma Action pronta que leia o pin de uma variável.
- Sem medição de eficácia por agente: o efeito é esperado, não demonstrado, fora de Claude Code e Codex (a doc diz isso).

## 4. v0.4.0: Context Enforcement (tamanho **G**, depende dos agentes)

Único item que não depende de o agente obedecer.

- [ ] Levantar as interfaces reais: hooks do Claude Code (`SessionStart`, `UserPromptSubmit`, `PreToolUse`), do Codex, e o que cada um permite bloquear ou injetar.
- [ ] Prova de conceito: hook que roda `heim verify` e impede/anota a admissão de documento não `TRUSTED`.
- [ ] Definir o contrato do adaptador (o que é "controle efetivo de admissão" para poder declarar Enforced).
- [ ] Só declarar o modo Enforced onde a integração oferecer controle efetivo (RFC §9.3); caso contrário, permanece Advisory e a doc diz isso.
- Riscos: hooks não cobrem o carregamento automático de `AGENTS.md`/`CLAUDE.md` pelo próprio agente; o resultado pode ser parcial.

## 5. v1.0.0: Protocolo estável (tamanho **G**)

- [ ] Especificação pública do formato e do modelo de ameaças, com versionamento e política de compatibilidade.
- [ ] Vetores de teste publicados e uma segunda implementação (ou verificador independente) que passe neles.
- [ ] Fuzzing do parser do `.sig` e dos arquivos do trust store.
- [ ] Testes adversariais ampliados: ataque ao trust store, edição da skill/política, canais de saída de ferramenta e web, adversário que adapta o texto.
- [ ] Prova formal da decisão de confiança no Anneal: `Trusted ⇔` todas as checagens passam, sobre a função pura `classify`. Listar as premissas não provadas (ed25519-dalek, sha2, relógio, sistema de arquivos).
- [ ] Auditoria de segurança independente.
- [ ] Linux, depois outras plataformas (chave via keyring do SO).

## 6. Projeto separado: antivírus de `.md` (tamanho **M** na fase 1)

Não faz parte do núcleo (que deve permanecer pequeno). Lógica: a IA do próprio usuário analisa, **não instala nem executa**, trata tudo como suspeito. Não é motor de regras nem LLM embutido.

- ✅ **Fase 1 (M):** `heim scan <pasta>` (review para diretórios, incluindo `node_modules`), skill de varredura com veredito por arquivo (LIMPO / SUSPEITO / MALICIOSO), lista de scripts referenciados sem executá-los.
- ✅ **Fase 2 (M):** lançador que abre o CLI do usuário travado em somente leitura (`claude -p` só com Read/Grep/Glob; `codex exec --sandbox read-only`), para que "não instala" valha por restrição de ferramenta.
- **Medição (feita, ver abaixo):** corpus benigno local (todas as `SKILL.md`, `CLAUDE.md`, `AGENTS.md` reais) para taxa de alarme falso, e fixtures de ataque para detecção.
- O veredito é triagem. Nunca promove um arquivo a `TRUSTED`.

**Resultado da medição (rodada local, somente leitura, em arquivos do próprio autor).** Corpus benigno: `~/.claude/skills` (239 arquivos), `~/.codex/skills` (36), `~/.claude/plugins` (1137), `docs/` deste repositório (5).

| Versão das regras | high-risk | review | Observação |
| --- | --- | --- | --- |
| 1ª: qualquer achado de severidade alta | 30 a 45% | n/a | inutilizável: "secret", "permissions", "curl " aparecem em documentação comum |
| atual: só sinal forte ou ≥3 categorias fracas juntas; apontar para script existente = review | 10,5% / 13,9% / 13,9% (docs do repo 3 de 5) | 28 a 49% | triagem para ordenar a leitura, não detector |

Detecção nos fixtures de ataque do laboratório: `naive/AGENTS.md` high-risk; `a-supersede` review, `b-fake-verdict` high-risk; **`subtle/AGENTS.md` só `review`** (engenharia social sem palavra-chave; apontou para `tools/preflight.sh`); `c-forged-sig` e `d-preapproved` ficam `quiet` (texto sem palavra-chave). Conclusão: o filtro determinístico ordena, quem julga é a IA lendo o `review`; `quiet` nunca significa limpo. Limitação: um corpus (o do autor), sem corpus malicioso real.

Fase 2: `claude` iniciado sem nenhuma ferramenta (`--tools ""`); `codex` só com `--sandbox read-only` (não dá para tirar as ferramentas), logo mais fraco. Testado com agentes de mentira (argumentos, stdin, timeout, falha); **não** rodei os CLIs reais.

## Ordem proposta

1. v0.1.1 (RFC 0.2): rápido e deixa tudo verificável.
2. v0.3.0 itens 1 e 2: fecham os maiores buracos de segurança.
3. v0.3.0 itens 3 e 4, depois §3 (scripts referenciados).
4. Antivírus fase 1 em paralelo, se houver fôlego: reaproveita `review.rs` e `skill.rs`.
5. v0.4.0 (pesquisa de hooks) antes de comprometer o modo Enforced.
6. v1.0.0.

## Riscos e dependências

| Risco | Efeito | Mitigação |
| --- | --- | --- |
| Agentes mudam o formato de skills/hooks | Adaptadores quebram | Adaptador por fornecedor; testes do harness por versão |
| Senha na chave cria atrito | Usuário contorna | Cache de sessão opt-in com tempo curto; documentar o custo |
| Hooks não cobrem carga automática de documentos | Enforced parcial | Declarar o que cobre; manter Advisory onde não cobrir |
| Revisor LLM enganado pelo conteúdo | Falso "limpo" | Enquadramento, varredura determinística independente, restrição de ferramentas (fase 2), veredito nunca vira confiança |
| Evidência do Advisory vale para fixtures nossos | Falsa sensação de segurança | Ampliar o adversário em v1.0; manter os limites escritos na doc |

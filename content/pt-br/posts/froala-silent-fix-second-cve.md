+++
title = 'A correção silenciosa que não corrigiu nada: de um bypass no Froala a dois CVEs'
description = 'Como uma avaliação autorizada levou a um bypass de URL javascript: em iframe do Froala, e como o patch silencioso da 5.6.1 deixou passar a variante com dois-pontos codificados e rendeu um segundo CVE.'
date = 2026-12-30
type = 'post'
draft = false
translationKey = 'froala-silent-fix-second-cve'
tags = ['security', 'froala', 'cve', 'xss']
categories = ['Segurança']
+++

Nas últimas semanas de 2026 acabei com dois CVEs na mesma área do Froala WYSIWYG Editor: **CVE-2026-162745** (VulDB [VDB-467783](https://vuldb.com/vuln/467783)) para o bypass original de normalização de URL `javascript:` em `iframe` nas versões 3.2.0–5.6.0, e **CVE-2026-162746** (VulDB [VDB-467784](https://vuldb.com/vuln/467784)) para o problema seguinte na 5.6.1. O segundo existe porque uma correção silenciosa tratou a string que eu tinha enviado, não o bug por baixo dela.

Foi assim que aconteceu.

## O primeiro achado: um bug de sanitizar e depois mutar

O primeiro problema apareceu durante uma avaliação de segurança autorizada em uma aplicação web de terceiros que embutia o Froala. O achado foi reportado em particular ao cliente dono da aplicação e depois reproduzido e validado de forma independente em versões oficiais do Froala, da 3.2.0 até a 5.6.0, em um ambiente isolado.

O comportamento relevante não tem nada de exótico. A allowlist padrão do Froala inclui `iframe` e `src`. Quando o editor processa uma URL `javascript:`, o `sanitizeURL()` rejeita o esquema e codifica os dois-pontos, transformando

```html
<iframe src="javascript://%0aparent.__poc=1"></iframe>
```

em uma URL codificada começando com `javascript%3A//`. O sanitizador roda em cima desse HTML já codificado: o DOMPurify não vê nenhum esquema `javascript:` literal e mantém o iframe e o `src`. Depois, *com a sanitização já concluída*, o `html.set()` faz uma substituição global:

```js
value = value.replace(/%3A\/\//g, "://");
```

Essa única linha reconstrói o esquema executável. O navegador decodifica `%0a` como uma quebra de linha, a quebra encerra o comentário `//` e o restante executa na origem que embute o editor.

O mesmo comportamento apareceu nas versões oficiais que testei, tanto no build empacotado quanto no core da 5.6.0, com `htmlExecuteScripts: false` e com o DOMPurify 3.5.0 ativo — global, explícito via `editor.opts.DOMPurify` ou ausente. O DOMPurify era chamado e ainda assim não impedia a execução, porque quando ele via a URL os dois-pontos já estavam codificados, e a transformação perigosa acontecia depois que ele retornava.

A causa raiz é uma falha de ordem: sanitiza, muta, e nunca revalida. Escrevi o relatório completo e publiquei o PoC, as evidências e o passo a passo em [froala-iframe-javascript-url-bypass](https://github.com/Andoreatta/froala-iframe-javascript-url-bypass) e na [página de divulgação](https://serial.experiments.network/security/froala-iframe-javascript-url-bypass/).

## O patch silencioso da 5.6.1

Depois chegou o Froala 5.6.1 com uma correção — sem advisory junto. O payload original parou de executar: o `src` do iframe era removido. É exatamente aí que muita gente para de testar e considera o problema resolvido.

Eu fui ler o código novo. O patch adicionou duas verificações:

1. O `hasScriptScheme()` remove caracteres de controle do valor e testa se existe um esquema literal `javascript:` ou `vbscript:`.
2. Um novo pós-filtro de IFRAME/EMBED olha o valor bruto do atributo e remove o atributo quando encontra o mesmo esquema literal.

As duas verificações fazem sentido isoladamente e, juntas, bloqueiam o payload exato que eu tinha reportado. Só que as duas rodam *antes* de a URL final ser reconstruída. A substituição `%3A//` → `://` continuava lá no `html.set()`. O `sanitizeURL()` continuava preservando um escape `%3A` já existente, e o DOMPurify continuava recebendo um valor que parecia um esquema desconhecido com `ALLOW_UNKNOWN_PROTOCOLS: true`.

Então a pergunta ficou simples: o que acontece se os dois-pontos já estiverem codificados antes de a nova verificação de esquema literal rodar?

## O segundo achado: o mesmo bug, uma camada antes

Este payload resolveu:

```html
<iframe src="javascript%3A//%0atop.__poc_new=1"></iframe>
```

O guarda vê `javascript%3A//…`, não `javascript://…`, então retorna falso e deixa o atributo em paz. Mais tarde, o `html.set()` restaura `%3A//` para `://` depois da sanitização exatamente como antes, e a URL executa na origem que embute o editor.

O `%3A` maiúsculo importa: a substituição de restauração do Froala diferencia maiúsculas de minúsculas, então `%3a` minúsculo não é restaurado e não executa. Mas havia bastante espaço em volta desse detalhe:

- esquemas com maiúsculas e minúsculas misturadas, como `JaVaScRiPt%3A//…`;
- uma tab no começo antes do esquema;
- outros terminadores de linha: `%0d`, `%E2%80%A8`, `%E2%80%A9`;
- entrada pelo Code View usando o `textarea.fr-code` de verdade;
- inicialização a partir de um `<textarea>` já preenchido;
- `form action="javascript%3A//…"`;
- builds empacotado e core, DOMPurify ausente, global ou explícito.

Os casos que não funcionaram foram igualmente úteis para mapear: o `html.insert()` não aplica a restauração, `%3a` minúsculo não é restaurado, dois-pontos codificados duas vezes (`%253A`) e barras codificadas (`%3A%2F%2F`) não executam, e dois-pontos codificados como entidade HTML são bloqueados. A matriz final de evidências tem 123 registros: 61 de bypass, 58 bloqueados e 4 informativos. O PoC lado a lado, os trechos de código e a metodologia estão em [froala-5.6.1-encoded-colon-bypass](https://github.com/Andoreatta/froala-5.6.1-encoded-colon-bypass) e na [página de divulgação da 5.6.1](https://serial.experiments.network/security/froala-5.6.1-encoded-colon-bypass/).

## Por que virou um segundo CVE

O problema da 5.6.1 não é simplesmente "o bug antigo continua funcionando". O payload antigo está bloqueado. O que falhou foi a *própria tentativa de correção*: uma verificação nova que olha a representação errada da URL, enquanto a reescrita pós-sanitização original continua no lugar. Isso é uma vulnerabilidade separada em uma versão separada, então seguiu o próprio caminho de divulgação.

As duas submissões foram aceitas pelo VulDB:

- **CVE-2026-162745** — VDB-467783, submissão #1148261, XSS no Froala WYSIWYG Editor 3.2.0–5.6.0.
- **CVE-2026-162746** — VDB-467784, submissão #1148330, XSS armazenado e baseado em DOM (CWE-79) no Froala 5.6.1.

Também falei diretamente com o desenvolvedor e criador do Froala, que sabia que a divulgação estava indo adiante pelo CNA.

## O que tirei disso

Algumas coisas ficaram na cabeça:

- **Revise a correção, não só o crash.** Um patch que bloqueia um payload é uma hipótese. O diff mostra o que o desenvolvedor estava pensando e onde esse raciocínio tem buracos.
- **Teste o mecanismo, não a string.** O bug nunca foi "a substring literal `javascript:`". Era "codifique o esquema, sanitize e depois decodifique de volta após a sanitização". Qualquer correção que só filtra uma representação do esquema vai deixar a próxima passar.
- **Correções silenciosas escondem regressões.** Lançar uma correção de segurança sem advisory dificulta que os usuários saibam que precisam atualizar, e faz uma correção incompleta parecer concluída. O bug seguinte só existiu porque a primeira correção foi parcial, e o segundo só ficou visível comparando o patch com a causa raiz original.
- **Sanitizar e depois mutar é sinal vermelho.** Se o HTML ou a URL é editado depois que o sanitizador retorna, valide exatamente a string final que chega ao sink.
- **Formas codificadas não são casos de borda.** `%3A` contra `:`, maiúscula contra minúscula, caracteres de controle e separadores de linha fazem parte do tratamento normal de URLs na web. Eles precisam estar nos testes de regressão.

Dois CVEs a partir de um bypass é um bom resultado para o relatório, mas o resultado melhor teria sido uma correção completa. Se você mantém um editor ou qualquer sanitizador de rich text, as checklists e evidências nos dois repositórios estão ali para ajudar a evitar a mesma armadilha.

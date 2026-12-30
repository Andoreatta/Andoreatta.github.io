+++
title = 'a "correção silenciosa" que não corrigiu nada (e me rendeu um segundo CVE)'
description = 'achei um XSS no Froala numa assessment, saiu um fix silencioso na 5.6.1, o fix deixou uma variante passar, resultado: dois CVEs. clássico.'
date = 2026-12-30
type = 'post'
draft = false
translationKey = 'froala-silent-fix-second-cve'
tags = ['security', 'froala', 'cve', 'xss']
categories = ['Segurança']
+++

então. acabei com dois CVEs basicamente no mesmo canto do Froala: **CVE-2026-162745** (VulDB [VDB-467783](https://vuldb.com/vuln/467783)) pro bypass original de URL `javascript:` em `iframe` nas 3.2.0-5.6.0, e **CVE-2026-162746** (VulDB [VDB-467784](https://vuldb.com/vuln/467784)) pro follow-up na 5.6.1.

o segundo só existe porque saiu um fix na surdina que corrigiu a string exata que eu mandei, não o bug por baixo dela. clássico.

## o primeiro bug

começou numa assessment autorizada de um app de terceiros que embutia o Froala. reportei em particular pro dono do app e depois reproduzi em versões oficiais do Froala 3.2.0-5.6.0 num ambiente isolado, pra não sobrar dúvida.

e o bug é meio bobo, sinceramente. a allowlist padrão do Froala permite `iframe` e `src`. quando bate uma URL `javascript:`, o `sanitizeURL()` fala "nope" e codifica os dois-pontos:

```html
<iframe src="javascript://%0aparent.__poc=1"></iframe>
```

vira `javascript%3A//...`. o DOMPurify recebe essa string codificada, não enxerga um esquema `javascript:`, e mantém o iframe + `src`. aí, *depois* que a sanitização já acabou, o `html.set()` faz isto:

```js
value = value.replace(/%3A\/\//g, "://");
```

e o esquema executável simplesmente... volta. o browser decodifica `%0a` como newline, o newline fecha o comentário `//`, e `parent.__poc=1` roda na origem da página que embute o editor. gg.

funcionou nas versões oficiais que testei, tanto no build empacotado quanto no core da 5.6.0, com `htmlExecuteScripts: false`, e com DOMPurify 3.5.0 ativo (global, explícito via `editor.opts.DOMPurify` ou ausente). o DOMPurify até rodou, só não serviu de nada: ele viu a URL codificada, e a mutação feia aconteceu depois que ele já tinha terminado.

resumo: a ordem tá errada. sanitiza primeiro, muta depois, nunca mais confere a string final. relatório completo, PoC e evidências estão em [froala-iframe-javascript-url-bypass](https://github.com/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass) e na [página de divulgação](https://serial.experiments.network/security/froala-iframe-javascript-url-bypass/).

## aí a 5.6.1 apareceu com um fix silencioso

o Froala 5.6.1 lançou uma correção sem advisory. o payload original parou de executar, aí o `src` do iframe sumia. a maioria das pessoas testa isso e dá por encerrado.

sinceramente? eu só fui tão fundo porque o primeiro report foi ignorado. sem resposta, nada. fiquei com tanta raiva que entrei em modo puro ódio: beleza, vou desmontar esse patch silencioso na mão. aí abri o código novo. o patch adicionou duas coisas:

1. `hasScriptScheme()` tira caracteres de controle e procura um esquema literal `javascript:` ou `vbscript:`.
2. um pós-filtro novo de IFRAME/EMBED olha o valor bruto do atributo e remove se achar o mesmo esquema literal.

quando eu finalmente li o `hasScriptScheme()`, o problema tava literalmente na minha cara:

```js
function hasScriptScheme(value) {
  return typeof value === 'string' &&
    /^(?:javascript|vbscript):/i.test(
      value.replace(/[\s\u0000-\u001f\u007f-\u009f]/g, '')
    );
}
```

a regex só bate em dois-pontos literal. aí desci até o `html.set()` e vi que a linha antiga de pós-sanitização continuava vivíssima:

```js
value = value.replace(/%3A\/\//g, "://");
```

foi esse o "aha". o guarda novo confere o `javascript:` antes de a URL ser reconstruída, mas o `sanitizeURL()` continua preservando um `%3A` que já existia, o DOMPurify continua recebendo `ALLOW_UNKNOWN_PROTOCOLS: true` com uma allowlist que permite `iframe` + `src`, e o `html.set()` continua virando `%3A//` de volta em `://` *depois* do guarda e *depois* do DOMPurify já ter rodado.

ou seja, o guarda e o passo de restauração olham pra dois momentos diferentes: o guarda vê a forma codificada, a restauração decodifica depois. eu não precisava de gadget novo. só precisava codificar os dois-pontos antes, pro guarda ver `javascript%3A//...` em vez de `javascript://...`.

então fiz a pergunta óbvia: e se os dois-pontos já estiverem codificados antes do check novo rodar?

## um dois-pontos codificado depois

foi isso aqui:

```html
<iframe src="javascript%3A//%0atop.__poc_new=1"></iframe>
```

o guarda vê `javascript%3A//...`, não `javascript://...`, retorna false e deixa o atributo em paz. mais tarde o `html.set()` faz o de sempre com `%3A//` virando `://` depois da sanitização, como se nada tivesse acontecido, e a URL roda na origem que embute o editor.

`%3A` maiúsculo importa porque o replace de restauração diferencia maiúscula de minúscula. `%3a` minúsculo não volta. mas ainda tinha bastante espaço em volta disso:

- esquemas misturando maiúscula e minúscula, tipo `JaVaScRiPt%3A//...`
- uma tab antes do esquema
- outras quebras de linha: `%0d`, `%E2%80%A8`, `%E2%80%A9`
- entrada no Code View usando o `textarea.fr-code` de verdade
- init a partir de um `<textarea>` já preenchido
- `form action="javascript%3A//..."`
- builds empacotado e core, DOMPurify desligado, global ou explícito

os casos que não funcionaram também ajudaram: `html.insert()` não aplica a restauração, `%3a` minúsculo não volta, dois-pontos codificados duas vezes (`%253A`) e barras codificadas (`%3A%2F%2F`) não executam, e dois-pontos como entidade HTML são bloqueados. matriz final: 123 registros (61 bypass, 58 bloqueados, 4 informativos). PoC lado a lado, trechos de código e metodologia estão em [froala-5.6.1-encoded-colon-bypass](https://github.com/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass) e na [página da 5.6.1](https://serial.experiments.network/security/froala-5.6.1-encoded-colon-bypass/).

## por que virou CVE #2

não é só "o bug antigo continua funcionando". o payload antigo tá bloqueado. o que falhou foi a própria tentativa de correção: um guarda novo olhando a representação errada da URL, enquanto a reescrita pós-sanitização original continuava no mesmo lugar. bug separado em versão separada, então foi pro próprio caminho de divulgação.

o VulDB aceitou as duas submissões:

- **CVE-2026-162745**, VDB-467783, submissão #1148261, XSS no Froala WYSIWYG Editor 3.2.0-5.6.0.
- **CVE-2026-162746**, VDB-467784, submissão #1148330, XSS armazenado e baseado em DOM (CWE-79) no Froala 5.6.1.

também falei diretamente com o desenvolvedor e criador do Froala; ele sabia que eu ia seguir com a divulgação pelo CNA.

## o que ficou pra mim

- **lê o diff, não só o crash.** um patch que bloqueia um payload é uma hipótese. o diff mostra o que o dev tava pensando, e onde esse raciocínio tem buraco.
- **testa o mecanismo, não a string.** o bug nunca foi "a substring literal `javascript:`". era "codifica o esquema, sanitiza, e decodifica de volta depois da sanitização". qualquer fix que só filtra uma representação vai deixar a próxima passar.
- **fix silencioso esconde regressão.** lançar correção de segurança sem advisory significa que o pessoal não sabe que precisa atualizar, e um fix incompleto parece resolvido. o follow-up só existiu porque o primeiro fix foi parcial, e só ficou visível comparando o patch com a causa raiz original.
- **sanitize-then-mutate é cursed.** se HTML ou URL é editado depois que o sanitizador retorna, valida exatamente a string final que chega no sink.
- **forma codificada não é edge case.** `%3A` vs `:`, maiúscula vs minúscula, caracteres de controle, separadores de linha. isso é tratamento normal de URL na web. bota no teste de regressão.
- **ódio é um ótimo debugger.** o segundo CVE existe literalmente porque o primeiro report foi ignorado e eu fiquei com raiva suficiente pra não deixar o patch silencioso passar. usa o combustível que funcionar, só canaliza pra evidência.

dois CVEs a partir de um bypass é um resultado legal pro relatório, mas o timeline melhor seria um fix completo. se você mantém um editor ou sanitizador de rich text, os repositórios têm as checklists e evidências. vai quebrar as suas próprias coisas antes que alguém faça isso por você.

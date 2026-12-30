+++
title = 'the "silent fix" that fixed nothing (and got me a second CVE)'
description = 'found a Froala XSS during an assessment, vendor shipped a quiet 5.6.1 fix, fix missed a variant, got two CVEs. classic.'
date = 2026-12-30
type = 'post'
draft = false
translationKey = 'froala-silent-fix-second-cve'
tags = ['security', 'froala', 'cve', 'xss']
categories = ['Security']
+++

so. I ended up with two CVEs for basically the same corner of Froala: **CVE-2026-162745** (VulDB [VDB-467783](https://vuldb.com/vuln/467783)) for the original `iframe` `javascript:` bypass in 3.2.0-5.6.0, and **CVE-2026-162746** (VulDB [VDB-467784](https://vuldb.com/vuln/467784)) for the follow-up in 5.6.1.

the second one exists because a fix went out quietly and fixed the exact string I sent, not the bug underneath it. classic.

## the first bug

this started during an authorized assessment of a third-party app that embedded Froala. reported it privately to the app owner, then reproduced it on stock Froala 3.2.0-5.6.0 in an isolated environment so there was zero doubt.

the bug is honestly kinda silly. Froala's default allowlist allows `iframe` and `src`. when it sees a `javascript:` URL, `sanitizeURL()` says nope and percent-encodes the colon:

```html
<iframe src="javascript://%0aparent.__poc=1"></iframe>
```

so it becomes `javascript%3A//...`. DOMPurify gets that encoded string, doesn't see a `javascript:` scheme, and keeps the iframe + `src`. then, *after* sanitization is done, `html.set()` does this:

```js
value = value.replace(/%3A\/\//g, "://");
```

and the executable scheme is just... back. browser decodes `%0a` to a newline, newline ends the `//` comment, `parent.__poc=1` runs in the embedding page's origin. gg.

it worked across the stock releases I tested, both packaged and core builds of 5.6.0, with `htmlExecuteScripts: false`, and with DOMPurify 3.5.0 active (global, explicit through `editor.opts.DOMPurify`, or absent). DOMPurify did run, it just didn't matter: it saw the encoded URL, and the ugly mutation happened after it was already done.

tl;dr the order is wrong: sanitize first, mutate after, never check the final string again. full report, PoC, and evidence are in [froala-iframe-javascript-url-bypass](https://github.com/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass) and on the [disclosure page](https://serial.experiments.network/security/froala-iframe-javascript-url-bypass/).

## then 5.6.1 showed up with a silent fix

Froala 5.6.1 shipped a fix with no advisory. the original payload stopped executing, then the iframe `src` got stripped. most people would test that and call it a day.

honestly? I only went this hard because the first report got ignored. no response, nothing. I was mad enough to go full spite mode: fine, I'll tear apart your silent patch myself. so I opened the new code. the patch added two things:

1. `hasScriptScheme()` strips control characters and checks for a literal `javascript:` or `vbscript:` scheme.
2. a new IFRAME/EMBED post-filter looks at the raw attribute and removes it if it sees the same literal scheme.

when I actually read `hasScriptScheme()`, the problem was staring right at me:

```js
function hasScriptScheme(value) {
  return typeof value === 'string' &&
    /^(?:javascript|vbscript):/i.test(
      value.replace(/[\s\u0000-\u001f\u007f-\u009f]/g, '')
    );
}
```

the regex only matches a literal colon. then I scrolled down to `html.set()` and saw the old post-sanitize line was still alive and well:

```js
value = value.replace(/%3A\/\//g, "://");
```

that was the whole "aha" moment. the new guard checks for `javascript:` before the URL is rebuilt, but `sanitizeURL()` still preserves an existing `%3A`, DOMPurify still gets `ALLOW_UNKNOWN_PROTOCOLS: true` with an allowlist that permits `iframe` + `src`, and `html.set()` still turns `%3A//` back into `://` *after* the guard and *after* DOMPurify already ran.

the guard and the restore step are looking at two different moments in time: the guard sees the encoded form, the restore decodes it later. I didn't need a new gadget. I just needed to pre-encode the colon so the guard sees `javascript%3A//...` instead of `javascript://...`.

so I asked the obvious question: what if the colon is already encoded before the new check runs?

## one encoded colon later

this did it:

```html
<iframe src="javascript%3A//%0atop.__poc_new=1"></iframe>
```

the guard sees `javascript%3A//...`, not `javascript://...`, returns false, and leaves the attribute alone. later `html.set()` does its `%3A//` to `://` thing after sanitization like nothing happened, and the URL runs in the embedding origin.

uppercase `%3A` matters because the restore replace is case-sensitive. lowercase `%3a` doesn't come back. still, there was plenty of room around that:

- mixed-case schemes, like `JaVaScRiPt%3A//...`
- a leading tab before the scheme
- other line endings: `%0d`, `%E2%80%A8`, `%E2%80%A9`
- Code View input through the real `textarea.fr-code`
- init from a prefilled `<textarea>`
- `form action="javascript%3A//..."`
- packaged and core builds, DOMPurify off, global, or explicit

the stuff that didn't work was useful too: `html.insert()` doesn't apply the restore, lowercase `%3a` is dead, double-encoded colons (`%253A`) and encoded slashes (`%3A%2F%2F`) don't execute, and entity-encoded colons get blocked. final matrix: 123 records (61 bypass, 58 blocked, 4 informational). side-by-side PoC, source excerpts, and methodology are in [froala-5.6.1-encoded-colon-bypass](https://github.com/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass) and on the [5.6.1 page](https://serial.experiments.network/security/froala-5.6.1-encoded-colon-bypass/).

## why this became CVE #2

it's not just "old bug still works." the old payload is blocked. what failed is the attempted fix itself: a new guard checking the wrong representation of the URL, while the original post-sanitize rewrite stayed right where it was. separate bug in a separate release, so it got its own disclosure path.

VulDB accepted both submissions:

- **CVE-2026-162745**, VDB-467783, submit #1148261, Froala WYSIWYG Editor 3.2.0-5.6.0 XSS.
- **CVE-2026-162746**, VDB-467784, submit #1148330, Froala 5.6.1 stored and DOM-based XSS (CWE-79).

also talked directly with Froala's developer and creator; he knew I was going forward with the disclosure through the CNA.

## stuff I took away

- **read the diff, not just the crash.** a patch that blocks one payload is a hypothesis. the diff shows what the dev was thinking, and where that thinking has holes.
- **test the mechanism, not the string.** the bug was never "the literal substring `javascript:`". it was "encode the scheme, sanitize, then decode it back after sanitization." any fix that only filters one representation is gonna miss the next one.
- **silent fixes hide regressions.** shipping a security fix with no advisory means users don't know to upgrade, and an incomplete fix looks finished. the follow-up only existed because the first fix was partial, and it was only visible by comparing the patch to the original root cause.
- **sanitize-then-mutate is cursed.** if HTML or a URL gets edited after the sanitizer returns, validate the exact final string that hits the sink.
- **encoded forms aren't edge cases.** `%3A` vs `:`, upper vs lower case, control chars, line separators. that's just normal URL handling on the web. put it in your regression tests.
- **spite is a great debugger.** the second CVE literally exists because the first report got ignored and I was too pissed off to let the silent patch slide. use whatever fuel works, just channel it into evidence.

two CVEs from one bypass is a cool outcome for the report, but the better timeline is one complete fix. if you maintain an editor or a rich-text sanitizer, the repos have the checklists and evidence. go break your own stuff before someone else does.

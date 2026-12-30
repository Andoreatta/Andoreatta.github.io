+++
title = 'The silent fix that fixed nothing: from one Froala bypass to two CVEs'
description = 'How an authorized assessment led to a Froala iframe javascript: bypass, and how the quiet 5.6.1 patch missed the encoded-colon variant and earned a second CVE.'
date = 2026-12-30
type = 'post'
draft = false
translationKey = 'froala-silent-fix-second-cve'
tags = ['security', 'froala', 'cve', 'xss']
categories = ['Security']
+++

In the last weeks of 2026 I ended up with two CVEs for the same area of the Froala WYSIWYG Editor: **CVE-2026-162745** (VulDB [VDB-467783](https://vuldb.com/vuln/467783)) for the original `iframe` `javascript:` URL normalization bypass in 3.2.0–5.6.0, and **CVE-2026-162746** (VulDB [VDB-467784](https://vuldb.com/vuln/467784)) for the follow-up in 5.6.1. The second one exists because a silent fix addressed the string I sent, not the bug underneath it.

Here is how it happened.

## The first finding: a sanitize-then-mutate bug

The first issue came up during an authorized security assessment of a third-party web application that embedded Froala. That observation was reported privately to the downstream client, then independently reproduced and validated against stock Froala releases from 3.2.0 through 5.6.0 in an isolated environment.

The relevant behavior is not exotic. Froala's default allowlist includes `iframe` and `src`. When it processes a `javascript:` URL, `sanitizeURL()` rejects the scheme and percent-encodes the colon, turning

```html
<iframe src="javascript://%0aparent.__poc=1"></iframe>
```

into an encoded URL starting with `javascript%3A//`. The sanitizer runs on that encoded markup: DOMPurify sees no literal `javascript:` scheme and keeps the iframe and its `src`. Then, *after* sanitization has already completed, `html.set()` performs a global replacement:

```js
value = value.replace(/%3A\/\//g, "://");
```

That single line reconstructs the executable scheme. The browser decodes `%0a` into a newline, the newline ends the `//` comment, and the rest executes in the editor's embedding origin.

The same behavior showed up across the stock releases I tested, in both the packaged and core builds of 5.6.0, with `htmlExecuteScripts: false`, and with DOMPurify 3.5.0 active — global, explicit through `editor.opts.DOMPurify`, or absent. DOMPurify was invoked and still did not prevent execution, because by the time it saw the URL the colon was already encoded, and the dangerous transformation happened after it returned.

The root cause is an ordering flaw: sanitize, then mutate, then never re-validate. I wrote the full report and published the PoC, evidence, and setup in [froala-iframe-javascript-url-bypass](https://github.com/Andoreatta/froala-iframe-javascript-url-bypass) and on the [disclosure page](https://serial.experiments.network/security/froala-iframe-javascript-url-bypass/).

## The quiet 5.6.1 patch

Froala 5.6.1 then arrived with a fix — without an advisory attached to it. The original payload stopped executing: the iframe `src` was removed. That is exactly where a lot of people would stop testing and call it done.

I opened the new code instead. The patch added two checks:

1. `hasScriptScheme()` strips control characters from the value and tests for a literal `javascript:` or `vbscript:` scheme.
2. A new IFRAME/EMBED post-filter looks at the raw attribute value and removes the attribute when it sees the same literal scheme.

Both checks are reasonable in isolation, and together they do block the exact payload I originally reported. They also both run *before* the final URL is rebuilt. The `%3A//` → `://` replacement was still there in `html.set()`. `sanitizeURL()` still preserved a pre-existing `%3A` escape, and DOMPurify still received a value that looked like an unknown scheme with `ALLOW_UNKNOWN_PROTOCOLS: true`.

So the question became simple: what happens if the colon is already encoded before the new literal-scheme check runs?

## The second finding: the same bug, one layer earlier

This payload did the job:

```html
<iframe src="javascript%3A//%0atop.__poc_new=1"></iframe>
```

The guard sees `javascript%3A//…`, not `javascript://…`, so it returns false and leaves the attribute alone. Later, `html.set()` restores `%3A//` to `://` after sanitization exactly as before, and the URL executes in the embedding origin.

Uppercase `%3A` matters: Froala's restoration replacement is case-sensitive, so lowercase `%3a` is not restored and does not execute. But there was plenty of room around that detail:

- mixed-case schemes such as `JaVaScRiPt%3A//…`;
- a leading tab before the scheme;
- alternative line terminators: `%0d`, `%E2%80%A8`, `%E2%80%A9`;
- Code View input through the real `textarea.fr-code`;
- initialization from a prefilled `<textarea>`;
- `form action="javascript%3A//…"`;
- packaged and core builds, DOMPurify absent, global, or explicit.

The cases that did not work were equally useful to map: `html.insert()` does not apply the restoration, lowercase `%3a` is not restored, double-encoded colons (`%253A`) and encoded slashes (`%3A%2F%2F`) do not execute, and entity-encoded colons are blocked. The final evidence matrix has 123 records: 61 bypass, 58 blocked, and 4 informational. The side-by-side PoC, source excerpts, and methodology are in [froala-5.6.1-encoded-colon-bypass](https://github.com/Andoreatta/froala-5.6.1-encoded-colon-bypass) and on the [5.6.1 disclosure page](https://serial.experiments.network/security/froala-5.6.1-encoded-colon-bypass/).

## Why it became a second CVE

The 5.6.1 issue is not just "the old bug still works". The old payload is blocked. What failed is the *attempted fix itself*: a new guard that checks the wrong representation of the URL, while the original post-sanitization rewrite remains in place. That is a separate vulnerability in a separate release, so it went through its own disclosure path.

Both submissions were accepted by VulDB:

- **CVE-2026-162745** — VDB-467783, submit #1148261, Froala WYSIWYG Editor 3.2.0–5.6.0 XSS.
- **CVE-2026-162746** — VDB-467784, submit #1148330, Froala 5.6.1 stored and DOM-based XSS (CWE-79).

I also spoke directly with Froala's developer and creator, who knew the disclosure was going forward through the CNA.

## What I took from this

A few things stuck with me:

- **Review the fix, not just the crash.** A patch that blocks one payload is a hypothesis. The diff tells you what the developer was thinking, and where that thinking has gaps.
- **Test the mechanism, not the string.** The bug was never "the literal substring `javascript:`". It was "percent-encode the scheme, sanitize, then decode it back after sanitization". Any fix that only filters one representation of the scheme will miss the next one.
- **Silent fixes hide regressions.** Shipping a security fix with no advisory makes it hard for users to know they should upgrade, and easy for an incomplete fix to look finished. The follow-up bug only existed because the first fix was partial, and the second one was only visible by comparing the patch to the original root cause.
- **Sanitize-then-mutate is a red flag.** If HTML or a URL is edited after the sanitizer returns, validate the exact final string that reaches the sink.
- **Encoded forms are not edge cases.** `%3A` versus `:`, uppercase versus lowercase, control characters, and line separators are normal parts of URL handling on the web. They belong in regression tests.

Two CVEs from one bypass is a decent outcome for the report, but the better outcome would have been one complete fix. If you maintain an editor or any rich-text sanitizer, the checklists and evidence in both repositories are there to help you avoid the same trap.

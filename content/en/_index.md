+++
title = 'srl.exp.net'
translationKey = 'home'
+++

{{< lain-hero >}}
**Lucas Andreatta** — Application Security Engineer at AI/R. AppSec, DevSecOps, pentest, red team and purple team. I read code like an attacker, break things with permission, and publish the evidence.

closing this world, opening the next.

<a class="profile-more" href="/about/">[ more about me → ]</a>
{{< /lain-hero >}}

<section class="notes-guide" aria-labelledby="security-title">
    <h2 class="notes-guide__title" id="security-title">Security research</h2>
    <p class="notes-guide__lede">Public PoCs and advisories for bugs I found and disclosed. Two Froala Editor XSS issues, both accepted by VulDB and assigned CVEs.</p>
    <ul class="notes-guide__items">
        <li>
            <a class="notes-guide__item" href="/security/froala-iframe-javascript-url-bypass/">
                <h3>CVE-2026-162745 · Froala 3.2.0–5.6.0</h3>
                <p>iframe URL normalization bypass: Froala sanitizes the markup, then rebuilds the executable scheme after sanitization. VDB-467783.</p>
                <span class="notes-guide__cta">[ open PoC &amp; advisory &rarr; ]</span>
            </a>
        </li>
        <li>
            <a class="notes-guide__item" href="/security/froala-5.6.1-encoded-colon-bypass/">
                <h3>CVE-2026-162746 · Froala 5.6.1</h3>
                <p>Encoded-colon bypass of the quiet 5.6.1 guard: the fix checked the literal scheme and missed the pre-encoded variant. VDB-467784.</p>
                <span class="notes-guide__cta">[ open PoC &amp; advisory &rarr; ]</span>
            </a>
        </li>
    </ul>
    <p class="notes-guide__note">All advisories and PoCs: <a href="/security/">/security/</a> · write-up: <a href="/posts/froala-silent-fix-second-cve/">the silent fix that fixed nothing</a>.</p>
</section>

<section class="notes-guide" aria-labelledby="notes-guide-title">
    <h2 class="notes-guide__title" id="notes-guide-title">How to use the notes</h2>
    <p class="notes-guide__lede">The notes are a working field manual, not a course. Pick the entry point that matches what you are doing.</p>
    <ul class="notes-guide__items">
        <li>
            <a class="notes-guide__item" href="/notes/">
                <h3>Learning a topic</h3>
                <p>Start at the section map. Each card says what the section covers and when to reach for it.</p>
                <span class="notes-guide__cta">[ browse all sections &rarr; ]</span>
            </a>
        </li>
        <li>
            <a class="notes-guide__item" href="/notes/oscp-labs/">
                <h3>Working a target</h3>
                <p>Follow the Lab Field Manual: methodology, command checklist, pattern library, and machine index.</p>
                <span class="notes-guide__cta">[ open the field manual &rarr; ]</span>
            </a>
        </li>
        <li>
            <a class="notes-guide__item" href="/tags/">
                <h3>Looking for something specific</h3>
                <p>Use the search in the header, or browse the tag index. Search covers the full text of every note.</p>
                <span class="notes-guide__cta">[ browse tags &rarr; ]</span>
            </a>
        </li>
    </ul>
</section>

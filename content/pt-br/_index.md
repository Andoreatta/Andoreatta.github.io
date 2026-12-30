+++
title = 'srl.exp.net'
translationKey = 'home'
+++

{{< lain-hero >}}
**Lucas Andreatta** — Application Security Engineer na AI/R. AppSec, DevSecOps, pentest, red team e purple team. Leio código com olhar de atacante, quebro coisas com permissão e publico a evidência.

fechando este mundo, abrindo o próximo.

<a class="profile-more" href="/pt-br/about/">[ mais sobre mim → ]</a>
{{< /lain-hero >}}

<section class="notes-guide" aria-labelledby="security-title">
    <h2 class="notes-guide__title" id="security-title">Pesquisa de segurança</h2>
    <p class="notes-guide__lede">PoCs e advisories públicos dos bugs que encontrei e divulguei. Dois CVEs aceitos pelo VulDB, cada um com PoC ao vivo, relatório e código.</p>
    <ul class="notes-guide__items">
        <li>
            <a class="notes-guide__item" href="/security/froala-iframe-javascript-url-bypass/">
                <h3>CVE-2026-162745 · XSS armazenado e DOM</h3>
                <p>Bypass de normalização de URL em iframe: o sanitizador roda e depois um passo seguinte reconstrói um esquema executável. CWE-79 · VDB-467783.</p>
                <span class="notes-guide__cta">[ abrir PoC &amp; advisory &rarr; ]</span>
            </a>
        </li>
        <li>
            <a class="notes-guide__item" href="/security/froala-5.6.1-encoded-colon-bypass/">
                <h3>CVE-2026-162746 · Bypass de dois-pontos codificados</h3>
                <p>Follow-up de um patch incompleto: o guarda verificou o esquema literal e deixou passar a variante pré-codificada. CWE-79 · VDB-467784.</p>
                <span class="notes-guide__cta">[ abrir PoC &amp; advisory &rarr; ]</span>
            </a>
        </li>
    </ul>
    <p class="notes-guide__note">Todos os advisories e PoCs: <a href="/security/">/security/</a> · write-up: <a href="/pt-br/posts/froala-silent-fix-second-cve/">a correção silenciosa que não corrigiu nada</a>.</p>
</section>

<section class="notes-guide" aria-labelledby="notes-guide-title">
    <h2 class="notes-guide__title" id="notes-guide-title">Como usar as notas</h2>
    <p class="notes-guide__lede">As notas são um manual de campo, não um curso. Escolha o ponto de entrada que combina com o que você está fazendo.</p>
    <ul class="notes-guide__items">
        <li>
            <a class="notes-guide__item" href="/notes/">
                <h3>Aprendendo um tópico</h3>
                <p>Comece pelo mapa de seções. Cada card diz o que a seção cobre e quando usá-la.</p>
                <span class="notes-guide__cta">[ ver todas as seções &rarr; ]</span>
            </a>
        </li>
        <li>
            <a class="notes-guide__item" href="/notes/oscp-labs/">
                <h3>Trabalhando um alvo</h3>
                <p>Siga o Lab Field Manual: metodologia, checklist de comandos, biblioteca de padrões e índice de máquinas.</p>
                <span class="notes-guide__cta">[ abrir o field manual &rarr; ]</span>
            </a>
        </li>
        <li>
            <a class="notes-guide__item" href="/tags/">
                <h3>Procurando algo específico</h3>
                <p>Use a busca no cabeçalho ou navegue pelas tags. A busca cobre o texto completo de todas as notas.</p>
                <span class="notes-guide__cta">[ navegar por tags &rarr; ]</span>
            </a>
        </li>
    </ul>
    <p class="notes-guide__note">As notas são mantidas em inglês.</p>
</section>

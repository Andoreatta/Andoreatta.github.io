+++
title = 'Sobre'
description = 'Lucas Andreatta — Application Security Engineer, AppSec, pentest, red team e pesquisador de CVEs.'
translationKey = 'about'
noIndent = true
+++

<p class="profile-kicker">[ perfil // appsec &amp; pentest ]</p>

<h2 class="profile-name">Lucas Andreatta</h2>

<p class="profile-role">Application Security Engineer @ AI/R</p>
<p class="profile-location">Curitiba, Paraná, Brasil</p>

<nav class="profile-links" aria-label="Perfis">
  <a href="https://www.linkedin.com/in/lucas-andreatta1/" rel="me noopener" target="_blank">[ linkedin ]</a>
  <a href="https://github.com/andoreatta" rel="me noopener" target="_blank">[ github ]</a>
</nav>

<dl class="profile-facts">
  <dt>Foco</dt><dd>AppSec · DevSecOps · pentest · red team · purple team · ISO 27001</dd>
  <dt>Publicado</dt><dd>2 CVEs, PoCs públicos e <a href="/notes/">notas de pentest</a></dd>
  <dt>Certificações</dt><dd>HTB CPTS · CRTA · MCRTA · ISC2 CC · EXIN ISFS</dd>
  <dt>Idiomas</dt><dd>Português · English · Русский</dd>
</dl>

Sou desenvolvedor e acabei migrando para segurança. Hoje trabalho entre código e
infraestrutura: leio aplicações por dentro, testo como atacante e ajudo o time a
corrigir o que aparece.

Curto o lado prático: entender a causa no código, provar o impacto no sistema e
deixar uma recomendação que dá para executar. Na prática, isso vai de code review
e AppSec até pentest interno, Active Directory e red team em AWS, Azure e GCP.

## O que eu faço

- **AppSec e code review** — leio código com olhar de dev: OWASP Top 10, autenticação e autorização, dependências, secrets, SAST/DAST e segurança no CI/CD.
- **Pentest e red team** — testo aplicações web e APIs, exploro falhas como SQLi, XSS, SSRF e RCE, e escrevo relatórios técnicos e executivos.
- **Ambientes internos e Active Directory** — enumeração, abuso de ACLs, Kerberoasting, AS-REP Roasting, movimentação lateral e caminhos até Domain Admin.
- **Cloud offensive security** — enumeração de serviços, IAM/RBAC, tokens, compute e storage em AWS, Azure e GCP, com cenários alinhados ao MITRE ATT&CK Cloud.

## Pesquisa de segurança

Publico PoCs, relatórios e as evidências dos bugs que encontro. Tudo fica em [/security/](/security/).

<div class="profile-research">
  <article class="profile-research__item">
    <p class="profile-research__title"><strong><a href="https://vuldb.com/vuln/467783">CVE-2026-162745</a></strong>: XSS armazenado e baseado em DOM em um editor WYSIWYG via bypass de normalização de URL em iframe (CWE-79/CWE-94/CWE-74, CVSS 6.1 do relatório, VulDB 4.3 problematic).</p>
    <p class="profile-research__links">
      <a href="/security/froala-iframe-javascript-url-bypass/">PoC e advisory</a>
      <a href="https://github.com/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass">código</a>
    </p>
  </article>
  <article class="profile-research__item">
    <p class="profile-research__title"><strong><a href="https://vuldb.com/vuln/467784">CVE-2026-162746</a></strong>: bypass de dois-pontos codificados na correção incompleta da mesma falha de normalização de URL (CWE-79/CWE-94/CWE-74, VulDB 4.3 problematic).</p>
    <p class="profile-research__links">
      <a href="/security/froala-5.6.1-encoded-colon-bypass/">PoC e advisory</a>
      <a href="https://github.com/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass">código</a>
    </p>
  </article>
</div>

Write-up: [a correção silenciosa que não corrigiu nada](/pt-br/posts/froala-silent-fix-second-cve/).

## Certificações

<ul class="profile-certs">
  <li><span class="cert">HTB CPTS</span><span class="note">Hack The Box Certified Penetration Testing Specialist — certificação prática com foco em enumeração, exploração web e de rede, Active Directory, pivoting, escalação de privilégios e relatórios.</span></li>
  <li><span class="cert">CRTA</span><span class="note">Certified Red Team Analyst — operações de red team, caminhos de ataque em Active Directory e evasão.</span></li>
  <li><span class="cert">MCRTA</span><span class="note">Multi-Cloud Red Team Analyst — identidade, IAM/RBAC e caminhos de ataque em AWS, Azure e GCP.</span></li>
  <li><span class="cert">ISC2 CC</span><span class="note">Certified in Cybersecurity — fundamentos de segurança, controle de acesso, redes e operações.</span></li>
  <li><span class="cert">EXIN ISFS</span><span class="note">Information Security Foundation based on ISO/IEC 27001 — fundamentos de gestão de segurança da informação.</span></li>
</ul>

<p class="profile-additional">Também: Acronis Cloud Tech Professional — Advanced Security; TrendAI Vision One Cloud Security Certified Practitioner; TrendAI Vision One Security Operations (SecOps) Certified Practitioner.</p>

## Experiência

<ol class="profile-timeline">
  <li><span class="when">2026–atual</span><span class="what"><strong>Application Security Engineer</strong> · AI/R</span></li>
  <li><span class="when">2026</span><span class="what"><strong>Analista de Segurança da Informação</strong> · Compwire</span></li>
  <li><span class="when">2026</span><span class="what"><strong>Analista de Segurança da Informação</strong> · L8 Security</span></li>
  <li><span class="when">2024–2026</span><span class="what"><strong>Analista de Segurança da Informação</strong> · Contego Security</span></li>
  <li><span class="when">2023–2024</span><span class="what"><strong>Desenvolvedor .NET</strong> · Fingertech</span></li>
  <li><span class="when">2023</span><span class="what"><strong>Instrutor de TI</strong> · On Byte</span></li>
</ol>


Aberto a conversas sobre AppSec, Product Security, Pentest, Red Team, Active
Directory e Cloud Security.

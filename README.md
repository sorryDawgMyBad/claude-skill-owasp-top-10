> **Archived 2026-09-29.** This skill is no longer maintained. Anthropic's official
> [`security-guidance`](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/security-guidance)
> plugin now covers the same ground through hooks that run on every edit, turn, and commit, and it
> accepts a `claude-security-guidance.md` policy file for project-specific rules. Install it with
> `/plugin install security-guidance@claude-plugins-official`. The content here remains available
> under Apache-2.0 for anyone who wants to fork it.

# OWASP Top 10 — Claude Code Skill

A Claude Code skill that brings the [OWASP Top 10 (2025)](https://owasp.org/Top10/2025/) into your coding workflow. When you write, modify, or review code that touches a security-sensitive surface (auth, input handling, DB queries, file paths, crypto, sessions, dependencies, error handling, logging), Claude auto-loads this skill and walks the Top 10 checklist with you — with concrete DO/DON'T code patterns across Python, TypeScript/Node, Go, Java, and .NET.

---

## ⚠️ Disclaimer — Please Read

**This skill is reference material, not a security guarantee.** It is provided **"AS IS" without warranty of any kind**, express or implied. See [LICENSE](LICENSE) for the full warranty disclaimer and limitation of liability under Apache License 2.0.

Specifically:

- **No guarantee of completeness.** The OWASP Top 10 is a starting point, not an exhaustive catalog. Following this checklist does not guarantee that code is free of vulnerabilities, and does not protect against threats outside the Top 10 (e.g., business logic flaws specific to your application, insider threats, social engineering, supply chain attacks not caught by dependency scanning, novel attack classes).
- **No substitute for professional review.** This skill does not replace formal threat modeling, qualified security review, penetration testing, or compliance audits. For applications handling regulated data (health, finance, authentication infrastructure, PII at scale) or high-risk operations, **engage qualified security professionals.**
- **Code examples are illustrative.** Examples are simplified to highlight the pattern and may omit framework-specific details, error handling, or production concerns that matter in your specific context. Adapt them carefully.
- **Tooling is not automated remediation.** Static analysis, dependency scanning, and secret scanning referenced here surface issues — they do not fix them, and they produce both false positives and false negatives.
- **No liability.** Authors and contributors accept no liability for damages arising from use, misuse, or inability to use this skill, to the maximum extent permitted by law. If your use case involves risk of financial loss, safety impact, or legal consequences, **obtain independent professional advice.**

In short: this is a well-researched checklist that reflects widely-accepted secure-coding practices, intended to help developers catch common mistakes earlier. It is not a substitute for expertise, judgment, or professional security services.

---

## What this skill does

When active, the skill:

1. **Triggers automatically** when you work on code matching security-sensitive surfaces (authentication, authorization, user input, database queries, file paths, uploads, crypto/secrets, sessions, deserialization, external URLs, third-party dependencies, error handling, logging).
2. **Provides a structured checklist** of the OWASP Top 10 (2025) categories, phrased as specific questions you can answer about your change.
3. **Surfaces "Red Flag" patterns** — specific code smells that should make you stop and reconsider.
4. **Lists common rationalizations** ("it's an internal tool," "the frontend validates this") and responds to each.
5. **Loads concrete DO/DON'T code patterns** from [patterns.md](patterns.md) when you're implementing or reviewing a specific category — across Python, TypeScript/Node, Go, Java, and .NET.
6. **Prompts you to run complementary tooling** (semgrep, gitleaks, `npm audit`, `pip-audit`, etc.) before declaring work done.

It is complementary to the built-in `/security-review` Claude Code command (which does branch-level review of pending changes) — not a replacement.

## Requirements

- [Claude Code](https://claude.com/claude-code) (CLI, desktop app, or IDE extension)
- The skill is installed as a user-level Claude Code skill

## Installation

Clone this repo into your Claude Code user skills directory:

**macOS / Linux:**

```bash
git clone https://github.com/sorryDawgMyBad/claude-skill-owasp-top-10 ~/.claude/skills/owasp-top-10
```

**Windows (PowerShell):**

```powershell
git clone https://github.com/sorryDawgMyBad/claude-skill-owasp-top-10 $env:USERPROFILE\.claude\skills\owasp-top-10
```

That's it. Claude Code discovers skills in `~/.claude/skills/` automatically on next session start.

### Updating

```bash
cd ~/.claude/skills/owasp-top-10
git pull
```

## Verifying it works

Start a new Claude Code session and ask something that touches one of the trigger surfaces, e.g.:

> *"Help me write a Flask endpoint that lets a user download their own invoice by ID."*

The `owasp-top-10` skill should activate, and Claude should:
- Walk the relevant A01 (Broken Access Control) and A10 (Mishandling of Exceptional Conditions) checks
- Warn about the IDOR and path traversal risks
- Suggest verification steps before declaring the work done

If the skill doesn't activate, you can force it by referencing it by name or by asking Claude to "check the OWASP Top 10 skill."

## What's inside

| File | Purpose |
|---|---|
| [`SKILL.md`](SKILL.md) | Main skill entry point — description, checklist table, red flags, rationalizations, verification steps |
| [`patterns.md`](patterns.md) | Per-category DO/DON'T code patterns loaded when implementing or reviewing a specific category |
| [`NOTICE`](NOTICE) | Attribution to the OWASP Foundation (source material is CC BY-SA 4.0) |

## Scope

**Covers:**
- OWASP Top 10 (2025) — all 10 categories with checklist questions and code patterns
- Python, TypeScript/Node, Go, Java, and .NET code examples
- Common cross-cutting concerns: input validation, IDOR, SSRF, XSS, CSRF, JWT pitfalls, path traversal, SSTI, argon2id password hashing, OAuth/OIDC pitfalls, CI/CD hardening

**Does not cover:**
- OWASP [API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) (a separate, complementary list — consider a sibling skill)
- OWASP [Mobile Top 10](https://owasp.org/www-project-mobile-top-10/) — different surface
- LLM/AI-specific risks (prompt injection, model extraction) — see OWASP Top 10 for LLM Applications
- Infrastructure/cloud security beyond application-layer misconfig (IAM design, network segmentation, WAF rules)
- Compliance/regulatory requirements (HIPAA, PCI-DSS, SOC 2, GDPR) — touched on in context but not comprehensive

## Related skills

This skill occupies one specific slot: **auto-triggering, in-editor, OWASP Top 10 (2025)-indexed, multi-language DO/DON'T reference**. For other security review modes, consider:

- **`/security-review`** — built-in Claude Code slash command. Branch-level review of pending changes. Complementary: use this skill *while writing*, `/security-review` *before merging*.
- **[peleg-jpg/claude-skill-security-audit](https://github.com/peleg-jpg/claude-skill-security-audit)** — on-demand full-repo audit, 14 categories, runs as parallel agents. Next.js/Supabase-leaning. Use when you want a point-in-time report rather than in-flow guidance.
- **[Artais-Security/claude-skills-security-code-review](https://github.com/Artais-Security/claude-skills-security-code-review)** — in-editor, category-triggered review with an offensive-pentester lens. Conceptual sibling to this skill but not OWASP-indexed.
- **[lautarozanuttini/npm_claude_skill_security](https://github.com/lautarozanuttini/npm_claude_skill_security)** — OWASP Top 10 (2021), npm/Node only, uses a `PreToolUse` hook to intercept `npm` commands.
- **[wrsmith108/claude-skill-security-auditor](https://github.com/wrsmith108/claude-skill-security-auditor)** — dependency-scanning wrapper around `npm audit` with severity-ranked output.

None of the above are endorsements — just pointers so readers can pick the right tool for their workflow.

## Contributing

**This repository is not accepting external pull requests.** It is solo-maintained, and the maintainer prefers to personally validate every change that ships to a skill teaching secure-coding practices.

Issues, however, are welcome:
- **Bug reports**
- **Pattern suggestions** (please cite OWASP, CWE, or vendor documentation)
- **Corrections** to existing patterns

See [CONTRIBUTING.md](CONTRIBUTING.md) for details. The skill is Apache-2.0 licensed — you are free to fork and adapt it.

## Attribution

This skill is a derivative work based on the **OWASP Top 10 (2025)**, © OWASP Foundation, licensed under [Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)](https://creativecommons.org/licenses/by-sa/4.0/). See [NOTICE](NOTICE) for full attribution.

The OWASP Foundation does not endorse this skill. All interpretations, examples, and recommendations here are the author's, based on the public OWASP material.

## License

This project is licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) for details. Source material (OWASP Top 10 content) is licensed separately under CC BY-SA 4.0 — see [NOTICE](NOTICE).

## Reporting Security Issues in This Skill

If you find a *security issue in the skill content itself* (e.g., a code example that would introduce a vulnerability if followed), please open a [GitHub issue](https://github.com/sorryDawgMyBad/claude-skill-owasp-top-10/issues) using the "Security correction" template. For urgent issues that shouldn't be public, email the maintainer (see the repo owner's GitHub profile).

For security issues in your own code, this skill is not the right place — consult a qualified security professional.

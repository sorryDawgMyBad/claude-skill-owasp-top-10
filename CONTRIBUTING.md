# Contributing

Thanks for your interest in improving this skill. Contributions are welcome and the process is lightweight.

## What's most useful

In rough priority order:

1. **New language examples** for existing categories — Ruby, Rust, Kotlin, Swift, PHP, C++, etc.
2. **Framework-specific patterns** — Django ORM specifics, Rails Strong Parameters, Spring Security, FastAPI/Pydantic, Express middleware, etc.
3. **Corrections** to existing code examples (edge cases, newer safer APIs, framework updates).
4. **New Red Flags** from real incidents you've encountered (keep them category-mapped and concrete).
5. **New Common Rationalizations** that teams actually use — particularly responses that shut them down cleanly.

## What's out of scope

- **Non-OWASP Top 10 topics** — we'll keep this skill focused on the 10 categories. API Security Top 10, Mobile Top 10, LLM Top 10 deserve their own sibling skills.
- **Tool reviews / vendor comparisons** — the skill lists tooling by category, not by ranking. No "Snyk vs. X" debates.
- **Compliance deep-dives** (HIPAA, PCI-DSS, SOC 2 specifics) — brief mentions are fine; detailed checklists belong elsewhere.
- **Absolute claims** like "this guarantees X" or "always safe" — contradicts the skill's posture and the disclaimer.

## How to propose a change

### Small changes (typo, one-line fix)

Open a pull request directly. Include a one-line description of what you changed and why.

### New pattern or example

1. Open an issue first using the **"New pattern"** template (under `.github/ISSUE_TEMPLATE/`) so we can discuss fit and placement before you invest time writing.
2. Once agreed, open a PR with:
   - The new pattern in `patterns.md`, placed under the correct category
   - A DON'T example (the anti-pattern) **and** a DO example (the safer alternative)
   - A short "Patterns" bullet or two explaining the principle
   - One paragraph maximum — this skill is a checklist, not a textbook

### Corrections to existing patterns

Open a PR directly with a brief explanation of *why* the change is correct. Citations to OWASP, NIST 800-63, or framework documentation are appreciated for anything non-obvious. If the change involves a security claim that reviewers should verify, flag it in the PR description.

## Style guide

- **Code examples** should be minimal and illustrative — not production-complete. Assume the reader is competent, skip boilerplate.
- **Labels**: `# DON'T` and `# DO` (or `// DON'T` / `// DO` in curly-brace languages). Keep consistent with existing examples.
- **Language**: be concise and direct. Avoid filler ("it's worth noting that..."). No emoji except in the rare cases already used.
- **Conservative claims**: "helps prevent," "reduces the risk of," "is often correct" — not "guarantees," "always," "never" (except for genuine absolutes like "never commit secrets to source").
- **Framework-specific examples**: name the framework/version in a comment so readers know the scope.

## Licensing your contribution

By submitting a pull request, you agree that your contribution is licensed under **Apache License 2.0** (the same license as this repository). If your contribution is derived from a third-party source (another blog post, another repo, OWASP cheat sheets), note the source in the PR so we can add proper attribution to [NOTICE](NOTICE).

## Testing changes locally

To test a change to the skill before submitting:

1. Clone this repo into your local Claude Code skills directory: `~/.claude/skills/owasp-top-10/` (replace any existing copy after backing it up).
2. Start a fresh Claude Code session.
3. Ask a question that should trigger the skill (e.g., "Help me add a login endpoint with password hashing").
4. Verify the skill activates and that your changes render correctly.
5. For content changes, also verify that the category you modified is covered in the response when Claude loads `patterns.md`.

## Reporting security issues in the skill content

If you find a code example in this skill that would *introduce* a vulnerability if followed, that's a high-priority bug. Open a GitHub issue using the **"Security correction"** template — or, if you'd prefer not to disclose publicly, contact the maintainer directly via their GitHub profile email.

## Code of Conduct

All interactions in issues and pull requests must follow the [Code of Conduct](CODE_OF_CONDUCT.md). Short version: be respectful, assume good intent, critique the work not the person.

## Questions

Open an issue and tag it `question`. For broader discussion about the skill's direction, use GitHub Discussions if enabled on the repo.

Thanks for contributing.

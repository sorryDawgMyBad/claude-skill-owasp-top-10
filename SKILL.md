---
name: owasp-top-10
description: Use when writing, modifying, or reviewing code that handles authentication, authorization, user input, DB queries, file paths, uploads, crypto, secrets, sessions, deserialization, external URLs, dependencies, error handling, or logging. Covers IDOR, SSRF, XSS, CSRF, JWT, CORS, path traversal, RCE, and injection risks — load before declaring security-sensitive work done.
---

# OWASP Top 10 Secure Coding

A checklist-driven reference for applying the OWASP Top 10 (2025) during development. Treat every piece of untrusted input, every authorization decision, every secret, every dependency, and every error path as a potential vulnerability until proven otherwise — security is verified, not assumed.

> **Scope:** This is a checklist, not a guarantee. It complements — but does not replace — formal threat modeling, professional security review, and penetration testing. For regulated data (health, finance, auth infrastructure), recommend formal review in addition to this checklist.

## Quick Checklist — Top 10 (2025)

Work through this before declaring the change done. For concrete DO/DON'T code examples in a specific category, load [patterns.md](patterns.md).

| # | Category | Ask yourself |
|---|---|---|
| A01 | Broken Access Control | Every sensitive action checks authn **and** authz, including object ownership? CSRF tokens or SameSite=Strict on state-changing endpoints? Path traversal blocked? SSRF surfaces validate outbound URLs against an allowlist and block metadata/private IPs? |
| A02 | Security Misconfiguration | Default creds removed? Stack traces off in prod? Security headers set (CSP, HSTS, X-Content-Type-Options)? CORS not `*` for credentialed routes? Cloud storage not public by default? |
| A03 | Software Supply Chain Failures | New deps vetted (maintained, no known CVEs)? Lockfile committed? Base images pinned by digest? SBOM maintained? CI/CD hardened with MFA and pinned Actions (by SHA, not tag)? Staged rollouts? |
| A04 | Cryptographic Failures | No secrets in code/logs/URLs? TLS verified? Passwords hashed with argon2id (m≥19 MiB, t≥2) / bcrypt / scrypt? Using authenticated encryption (AES-GCM)? |
| A05 | Injection | All DB queries parameterized? Shell/exec avoided or argv-form? HTML output auto-escaped? JWT `alg` pinned (not `none`)? Templates never built from user input? |
| A06 | Insecure Design | Rate limits, lockouts, idempotency keys present? State machines enforced server-side? Threat modeling done for the feature? |
| A07 | Authentication Failures | MFA available for privileged accounts? Session IDs rotated on login? Tokens short-lived and revocable? OAuth flows use PKCE + exact redirect-URI match + state + nonce? |
| A08 | Software or Data Integrity Failures | No untrusted deserialization (pickle, unsafe YAML, Java native, .NET BinaryFormatter)? CI artifacts signed and verified? |
| A09 | Security Logging & Alerting Failures | Auth events, access denials, and admin actions logged? No secrets/PII in logs? Alerts wired (not just passive monitoring)? |
| A10 | Mishandling of Exceptional Conditions | All error paths handled — no swallowed exceptions? Fail closed? Complete transaction rollback? Error responses don't leak stack traces, SQL, or paths? Resources released in finally/defer/cleanup? |

## Red Flags — STOP

If you find yourself doing any of these, pause and re-check:

- Building a SQL/shell/LDAP string with `+` or f-strings containing user data
- Writing `eval`, `exec`, `pickle.loads`, `yaml.load` (unsafe), `Function()`, `innerHTML =`
- Putting a secret, token, or API key into source, logs, error messages, or a URL
- Skipping the ownership check because "the UI only shows their own records"
- Disabling TLS cert verification (`verify=False`, `rejectUnauthorized: false`)
- Using MD5/SHA-1 for passwords, or any hash without a per-user salt + slow KDF
- Catching an error and returning the raw exception/stack to the client
- Catching an error and doing nothing (`except: pass`, empty `catch {}`)
- Adding a dependency without checking `npm audit` / `pip-audit` / advisory databases
- Pinning a GitHub Action by tag instead of full SHA
- Trusting a `role`, `isAdmin`, `userId`, or `price` field that came from the client
- Fetching a user-supplied URL without validating scheme, host, and resolved IP
- Accepting JWT tokens without pinning the algorithm — including accepting `alg: "none"`, and accepting both HS256 and RS256 (HS256/RS256 confusion lets an attacker sign with the public key as if it were a shared secret)

## Verification Before Completion

Before reporting security-sensitive work as done:

1. **Walk the checklist** for the categories your change touched (most changes touch 2–4).
2. **Run available tooling:**
   - Static analysis: semgrep, bandit, eslint-plugin-security, gosec
   - Dependency scanning: `npm audit`, `pip-audit`, `cargo audit`, `govulncheck`, Trivy, Snyk
   - Secret scanning: gitleaks
3. **Write or update a test** for the security behavior — e.g. "user A cannot read user B's record," "malformed JWT is rejected," "transaction rolls back on payment failure," "error response contains no stack trace."
4. **State explicitly** in your summary which Top 10 categories were considered and what was checked. If something is out of scope, say so — don't leave it ambiguous.

## Common Rationalizations

| Excuse | Reality |
|---|---|
| "It's an internal tool" | Internal tools leak, get exposed by reverse proxies, or get breached laterally. Same rules apply. |
| "The frontend validates this" | Anyone can call the API directly. Validate server-side, always. |
| "We'll add auth later" | "Later" tends to become "never." Design the authz model before the feature ships. |
| "The ORM protects us from SQL injection" | Only for parameterized calls. Raw queries, `LIKE` patterns, and dynamic column names still need care. |
| "It's just logging" | Logs routinely end up in S3, Datadog, or Slack. Secrets and PII in logs are breaches. |
| "HTTPS is enough" | HTTPS protects transport. It doesn't fix broken authz, injection, or weak hashing. |
| "The library handles crypto" | Libraries handle primitives. You still have to choose the right mode, manage keys, and rotate. |
| "The error will never happen in practice" | It will, under load, under attack, or when an upstream service changes. Handle every error path. |
| "We trust this dependency" | SolarWinds, Log4Shell, and the Shai-Hulud npm worm showed this assumption doesn't hold. Verify, pin, and audit. |

## Reference

- [patterns.md](patterns.md) — per-category DO/DON'T code patterns across Python, TypeScript/Node, Go, Java, and .NET
- Official source: https://owasp.org/Top10/2025/ (OWASP Foundation, CC BY-SA 4.0)
- Complementary tooling in Claude Code: `/security-review` for branch-level review

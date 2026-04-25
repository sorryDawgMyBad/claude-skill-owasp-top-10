# OWASP Top 10 (2025) — DO/DON'T Patterns

Concrete code patterns for each category. Load this file when implementing or reviewing a specific category — not when just scanning the checklist.

Examples span Python, TypeScript/Node, Go, Java, and .NET where useful. The principles port across languages.

> **Reminder:** These patterns are a starting point, not a guarantee. Every codebase has specifics that change what "safe" looks like. When in doubt, consult your framework's security documentation and, for anything sensitive, a professional security review.

---

## A01 — Broken Access Control

**The rule:** Every request that reads or mutates a resource must verify (1) the user is authenticated and (2) this specific user is allowed to act on this specific resource.

### IDOR (Insecure Direct Object Reference)

```python
# DON'T — trusts the client-supplied ID, no ownership check
@app.get("/orders/<order_id>")
def get_order(order_id):
    return db.orders.find_one({"_id": order_id})
```

```python
# DO — authz enforced at the data layer
@require_auth
@app.get("/orders/<order_id>")
def get_order(order_id):
    order = db.orders.find_one({"_id": order_id, "owner_id": current_user.id})
    if not order:
        abort(404)
    return order
```

**Note on 404 vs. 403:** For resources a user shouldn't know exist (cross-tenant leakage), 404 avoids leaking existence. For same-tenant authorization failures, 403 is often correct. Choose based on what you're protecting — the principle is "don't leak more than necessary," not a universal rule.

### Role / Privilege Escalation

```typescript
// DON'T — role comes from request body, attacker posts {"role":"admin"}
app.post("/users", (req, res) => {
  db.users.insert({ email: req.body.email, role: req.body.role });
});

// DO — role set server-side from a trusted source
app.post("/users", requireAuth, (req, res) => {
  db.users.insert({ email: req.body.email, role: "member" });
});
```

**Patterns:**
- Enforce authz at the data layer (`WHERE owner_id = $user`) — not just the route.
- Deny by default. New routes opt in to being public.
- Never accept `role`, `isAdmin`, `tenantId`, or `userId` from the client on write paths.

### Path Traversal (CWE-22)

File paths constructed from user input without validation let attackers escape the intended directory.

```python
# DON'T — attacker sends filename="../../etc/passwd"
def download(filename):
    return send_file(f"/var/uploads/{filename}")

# DO — resolve and confirm the final path stays in the allowed directory
from pathlib import Path

UPLOAD_ROOT = Path("/var/uploads").resolve()

def download(filename):
    target = (UPLOAD_ROOT / filename).resolve()
    if not target.is_relative_to(UPLOAD_ROOT):  # Python 3.9+
        abort(400)
    if not target.is_file():
        abort(404)
    return send_file(target)
```

```typescript
// Node / TypeScript equivalent
import path from "node:path";

const UPLOAD_ROOT = path.resolve("/var/uploads");

function download(filename: string) {
  const target = path.resolve(UPLOAD_ROOT, filename);
  if (!target.startsWith(UPLOAD_ROOT + path.sep)) throw new Error("invalid path");
  return target;
}
```

**Patterns:**
- Resolve both the root and the target, then compare. Never rely on string-level checks (`../` filtering is bypass-prone via URL-encoding, Unicode, or double-encoding).
- For file *uploads*, also: validate extension against an allowlist, use a server-generated filename, store outside the web root, set `Content-Disposition: attachment` on download, scan with an AV/sandbox for executable content.

### CSRF (CWE-352)

CSRF remains a risk for cookie-authenticated endpoints (session cookies, auth cookies). OWASP 2025 covers it under A01.

```javascript
// DO — auth cookie with strict same-site for pure auth/session cookies
res.cookie("session", sessionId, {
  httpOnly: true,
  secure: true,
  sameSite: "strict",  // "lax" allows top-level GET CSRF windows; "strict" is preferred for session cookies
  maxAge: 1000 * 60 * 60 * 8,
});
```

**Defense-in-depth for state-changing endpoints:**
- **SameSite=Strict** session cookies (or Lax + explicit CSRF tokens on state-changing endpoints)
- **Double-submit cookie** or **synchronizer token** pattern for forms
- **Origin / Referer header validation** on POST/PUT/DELETE — reject if origin isn't in your allowlist
- **Custom header requirement** for JSON APIs (`X-Requested-With`) — a custom header forces a CORS preflight, which your CORS policy must reject for unknown origins. This protection only holds if your CORS allowlist is correct; a permissive `Access-Control-Allow-Origin` (especially with credentials) reopens the door.
- **Never use GET for state-changing operations** — they're cacheable, linkable, and trivially CSRF'd

### SSRF (Server-Side Request Forgery)

SSRF was A10 in 2021 and is folded into A01 in 2025 (CWE-918). The attack is the same: your server fetches a URL, attacker controls the URL, attacker reaches your internal network or cloud metadata.

```python
# DON'T — attacker sends url=http://169.254.169.254/latest/meta-data/iam/security-credentials/
response = requests.get(user_url)
```

**Safe pattern — validate scheme, host, and every resolved IP before fetching:**

```python
from urllib.parse import urlparse
import ipaddress
import socket
import requests

ALLOWED_SCHEMES = {"http", "https"}
BLOCKED_NETWORKS = [ipaddress.ip_network(n) for n in [
    "0.0.0.0/8",         # "this host"
    "10.0.0.0/8",        # RFC1918 private
    "100.64.0.0/10",     # CGNAT
    "127.0.0.0/8",       # loopback
    "169.254.0.0/16",    # link-local incl. AWS/GCP/Azure metadata (169.254.169.254)
    "172.16.0.0/12",     # RFC1918 private
    "192.168.0.0/16",    # RFC1918 private
    "::1/128",           # IPv6 loopback
    "fc00::/7",          # IPv6 unique local
    "fe80::/10",         # IPv6 link-local
    "::ffff:0:0/96",     # IPv4-mapped IPv6 (bypass vector)
]]
BLOCKED_HOSTS = {
    "metadata.google.internal",      # GCP metadata alias
    "metadata",                       # common internal alias
}

def _is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        any(ip in net for net in BLOCKED_NETWORKS)
        or ip.is_loopback or ip.is_link_local or ip.is_private
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )

def safe_fetch(url: str, timeout: float = 5.0) -> requests.Response:
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValueError("scheme not allowed")
    host = parsed.hostname
    if not host or host.lower() in BLOCKED_HOSTS:
        raise ValueError("host not allowed")

    # Resolve once, check EVERY returned address
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    infos = socket.getaddrinfo(host, port)
    ips = {info[4][0] for info in infos}
    if not ips:
        raise ValueError("no addresses")
    for addr in ips:
        if _is_blocked(ipaddress.ip_address(addr)):
            raise ValueError(f"blocked address: {addr}")

    return requests.get(
        url,
        timeout=timeout,
        allow_redirects=False,   # each hop is a new URL — re-validate before following
        stream=True,             # don't load arbitrarily large responses
    )
```

> **Residual risk — DNS rebinding.** Validation happens at `getaddrinfo`; the HTTP client does its own DNS lookup at connect time. A determined attacker can answer the second lookup with a private IP. Closing this gap inside the Python application is non-trivial — it requires pinning the TCP connection to a validated IP while preserving the original hostname for SNI and certificate verification. Approaches that work: a custom `httpx` transport that opens the connection to the validated IP and sets `server_hostname=<original host>`; or `urllib3` used directly with a manually-built `HTTPSConnection` whose `host` is the original hostname and whose connection target is the validated IP. **Treat the network egress layer as the primary defense**: run the fetcher in a restricted egress context (separate VPC, egress proxy that re-validates, no route to RFC1918 / metadata IPs). Earlier versions of this skill showed a `requests.HTTPAdapter` that overrode `get_connection` — that override is silently ignored on `requests` ≥ 2.32.2 (which calls `get_connection_with_tls_context` instead), so it has been removed.

**Patterns:**
- **Prefer an allowlist of hostnames** over a blocklist when the use case permits (e.g., "only fetch from these three partner domains") — this avoids the rebinding problem entirely.
- **Block all private/special IPs** (v4 and v6) including CGNAT, IPv4-mapped IPv6, and the "this host" `0.0.0.0/8` range.
- **Block metadata hostnames** in addition to IPs — cloud providers expose aliases like `metadata.google.internal`.
- **Disable redirects** (`allow_redirects=False`) — every hop is a new URL that needs re-validation.
- **Use IMDSv2** on AWS EC2 (session-token-based) — makes metadata unreachable via simple SSRF even when an SSRF bug exists.
- **Short timeouts and bounded response size**, and run the fetcher in a network-restricted egress context — the most reliable defense against rebinding and exfiltration.

---

## A02 — Security Misconfiguration

### Checklist

- Default admin credentials changed or disabled
- Debug mode / stack traces **off** in production (Django `DEBUG=False`, Rails `config.consider_all_requests_local = false`)
- Error responses do not include exception messages, stack traces, or SQL
- Security headers set:
  - `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`
  - `Content-Security-Policy` (**tuned per app** — Helmet's default CSP is strict and breaks many apps; don't just disable it, tune it)
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `X-Frame-Options: DENY` (or CSP `frame-ancestors`)
- CORS: explicit allowlist of origins. Never `Access-Control-Allow-Origin: *` on a route that accepts credentials.
- Cloud storage (S3, GCS, Azure Blob): buckets not public unless intentionally so. Object-level public ACLs denied at the account level. Access logging enabled.
- Directory listing disabled on static hosts.

### Example — Node/Express

```javascript
import helmet from "helmet";
import crypto from "node:crypto";

// DO — generate a per-request nonce, drop 'unsafe-inline' for scripts.
//      strict-dynamic + nonce is the modern recommendation: trust nonced scripts
//      and any scripts they load, drop host allowlists entirely for script-src.
app.use((req, res, next) => {
  res.locals.cspNonce = crypto.randomBytes(16).toString("base64");
  next();
});

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: [
        "'self'",
        (req, res) => `'nonce-${res.locals.cspNonce}'`,
        "'strict-dynamic'",   // trusted scripts can load further scripts (drops host allowlists)
      ],
      // For inline styles, prefer nonces too. 'unsafe-inline' is a last resort.
      styleSrc: ["'self'", (req, res) => `'nonce-${res.locals.cspNonce}'`],
      imgSrc: ["'self'", "data:"],
      // Reporting endpoint: catches violations in prod without breaking the page
      reportUri: "/csp-report",
    },
  },
}));

// Inline scripts/styles must reference the nonce in your templates:
// <script nonce="<%= cspNonce %>">…</script>

app.use(cors({ origin: ["https://app.example.com"], credentials: true }));

app.use((err, req, res, next) => {
  logger.error(err);  // full detail server-side
  res.status(500).json({ error: "Internal error" });  // opaque to client
});
```

`'unsafe-inline'` defeats the main XSS protection CSP provides. If you cannot adopt nonces immediately, ship a `Content-Security-Policy-Report-Only` header first, fix the violations, then enforce. Avoid host allowlists for `script-src` when possible — they have a [long history of bypasses](https://research.google/pubs/pub45542/); `strict-dynamic` + nonces is the recommended path.

### Infrastructure-as-Code

Cloud misconfigurations often start in Terraform, CDK, or Pulumi. Scan IaC with tools like `tfsec`, `checkov`, or Semgrep IaC rules before apply. Common issues: public S3 buckets, overly permissive IAM roles, security groups open to `0.0.0.0/0`, disabled encryption at rest.

---

## A03 — Software Supply Chain Failures

**New in 2025.** Evolved from 2021's "Vulnerable & Outdated Components" (A06) and parts of "Software & Data Integrity Failures" (A08). Covers the full lifecycle of third-party code — sourcing, building, distributing, and updating.

### Dependency Hygiene

- Commit lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`, `Cargo.lock`, `go.sum`).
- Pin dependencies with hashes where supported (`pip install --require-hashes`, `npm ci` with integrity hashes in lockfile).
- Run audit tooling and act on findings:
  - **JavaScript/Node**: `npm audit`, `pnpm audit`, Snyk, OSV-Scanner, Semgrep Supply Chain
  - **Python**: `pip-audit`, `safety`
  - **Go**: `govulncheck`, `go mod verify`
  - **Rust**: `cargo audit`
  - **Ruby**: `bundler-audit`
  - **Java**: OWASP Dependency-Check, Snyk
  - **Container images**: Trivy, Grype, Syft
- Pin Docker base images **by digest** for production: `FROM python:3.12-slim@sha256:abc123...`, not `FROM python:3.12-slim`.
- Before adding a dep, check: last release date, open CVEs, maintainer count, stars vs. weekly downloads ratio. Typosquatting is common — confirm the package name is correct. A fresh dep with 3 downloads/week and one maintainer is a supply-chain risk.
- Subscribe repo to security advisories (GitHub Dependabot, Renovate).

### CI/CD Pipeline Hardening

```yaml
# DON'T — tag can be moved to a malicious commit
- uses: actions/checkout@v4

# DO — pin by full commit SHA
- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
```

- Protect CI/CD secrets with **OIDC federation** (GitHub Actions → AWS/GCP/Azure) rather than long-lived tokens.
- Enforce MFA on all accounts with push access to repos and package registries (npm, PyPI, crates.io).
- Review third-party GitHub Actions before adopting — read the source, not just the README. Pin by SHA.
- Use separate build environments for CI and production.
- Sign artifacts with **Sigstore / cosign** for container images and releases; verify signatures on pull.

### Language-Specific Pinning

```java
// Maven (pom.xml) — pin exact versions, not ranges
<dependency>
  <groupId>org.springframework</groupId>
  <artifactId>spring-core</artifactId>
  <version>6.1.4</version>  <!-- not [6.0,) -->
</dependency>
```

```go
// Go — go.sum contains hashes; run `go mod verify` in CI
// Enable GOSUMDB checks; don't disable with GOFLAGS=-insecure
```

### SBOM + Staged Rollouts

- Maintain an SBOM (CycloneDX or SPDX) for production deployments. Generate in CI, store alongside artifacts.
- Monitor CVE/NVD databases and subscribe to vulnerability alerts for components in your SBOM.
- Implement **staged rollouts** — don't deploy updates simultaneously across all environments. Canary → staging → production with monitoring between.
- Track and document supply chain changes (repos, IDEs, build tools, artifacts).

### Real-World Context

SolarWinds (2019), Log4Shell (2021), the `event-stream` npm incident, and the 2025 Shai-Hulud npm worm all exploited supply chain trust. Damage from a compromised dependency often exceeds any single application vulnerability.

---

## A04 — Cryptographic Failures

### DON'T

```python
# MD5/SHA-1/SHA-256 alone for passwords — no salt, no slow KDF
hashlib.sha256(password.encode()).hexdigest()

# ECB mode — reveals plaintext patterns
AES.new(key, AES.MODE_ECB)

# Hardcoded secret
JWT_SECRET = "supersecret123"
```

```javascript
// Disabling cert verification to "make it work"
const client = axios.create({ httpsAgent: new https.Agent({ rejectUnauthorized: false }) });
```

### DO — Password Hashing (Argon2id with concrete parameters)

```python
from argon2 import PasswordHasher

# OWASP Password Storage Cheat Sheet minimums for argon2id (2025):
#   memory_cost (m) >= 19 MiB, time_cost (t) >= 2, parallelism (p) >= 1
ph = PasswordHasher(
    time_cost=3,          # iterations — raise if hardware allows
    memory_cost=65536,    # 64 MiB — well above the 19 MiB floor
    parallelism=4,        # tune to available cores
    hash_len=32,
    salt_len=16,
)

hashed = ph.hash(password)

# Verification — note the rehash-on-parameter-upgrade pattern
def verify_password(stored_hash: str, candidate: str) -> bool:
    try:
        ph.verify(stored_hash, candidate)
    except Exception:
        return False
    # If we upgraded parameters, re-hash on successful login
    if ph.check_needs_rehash(stored_hash):
        new_hash = ph.hash(candidate)
        db.users.update_password(user_id, new_hash)
    return True
```

If argon2id isn't available, **bcrypt (cost ≥ 12)** and **scrypt (N=2^17, r=8, p=1)** are acceptable alternatives. Never a raw SHA-family hash. Never without a per-user salt.

### DO — Authenticated Encryption

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

key = AESGCM.generate_key(bit_length=256)   # store in KMS / secret manager
aesgcm = AESGCM(key)
nonce = os.urandom(12)                       # unique per message; never reuse with same key
ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=b"context")
# store/transmit: nonce + ciphertext + (optional key_id for rotation)
```

**Patterns:**
- **Passwords**: argon2id > bcrypt > scrypt. Never raw SHA-*. Always per-user salt + slow KDF.
- **Symmetric encryption**: AES-GCM or ChaCha20-Poly1305 (AEAD). Never ECB. Nonce must be unique per key; store `key_id` alongside ciphertext to enable rotation.
- **TLS**: always verify certificates. If a dev cert is broken, fix the cert — don't disable verification.
- **Secrets**: env vars, secret manager (1Password, Vault, AWS/GCP Secrets Manager), or KMS. Never in code, logs, URLs, or client-side bundles.
- **Design for key rotation from day one**: include a `key_id` in ciphertext/tokens so you can decrypt old data while encrypting new data with a new key.

---

## A05 — Injection

### SQL — Python

```python
# DON'T
cursor.execute(f"SELECT * FROM users WHERE email = '{email}'")

# DO — parameterized
cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
```

### SQL — Go

```go
// DON'T — concatenation
db.Query(fmt.Sprintf("SELECT * FROM users WHERE email = '%s'", email))

// DO — placeholders
db.Query("SELECT * FROM users WHERE email = $1", email)

// html/template auto-escapes by default; don't use text/template for HTML
```

### SQL — Java

```java
// DON'T — string concat
Statement s = conn.createStatement();
ResultSet rs = s.executeQuery("SELECT * FROM users WHERE email = '" + email + "'");

// DON'T — partial fix: parameterizing one column while concatenating user input
//          into the rest of the query string is still injection.
PreparedStatement ps = conn.prepareStatement(
    "SELECT * FROM users WHERE id = " + userId + " AND status = ?"); // userId still unsafe
ps.setString(1, status);

// DO — PreparedStatement with parameter binding for every user-controlled value
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE email = ?");
ps.setString(1, email);
ResultSet rs = ps.executeQuery();
```

Only the `?` placeholders are safe. If you find yourself concatenating any user-controlled value into the SQL string — even alongside parameterized values — that path is still injectable.

### SQL — .NET (Entity Framework / ADO.NET)

```csharp
// DON'T
var sql = $"SELECT * FROM Users WHERE Email = '{email}'";

// DO — parameterized (ADO.NET)
using var cmd = new SqlCommand("SELECT * FROM Users WHERE Email = @Email", conn);
cmd.Parameters.AddWithValue("@Email", email);

// EF Core: LINQ is parameterized by default; FromSqlRaw requires caution
var user = db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Email = {email}");
```

### Dynamic Identifiers

Table/column names can't be parameterized — allowlist them:

```python
SORT_COLUMNS = {"created_at", "name", "price"}
if sort not in SORT_COLUMNS:
    abort(400)
query = f"SELECT * FROM products ORDER BY {sort}"
```

### Command / Shell

```python
# DON'T — filename = "a.png; rm -rf /"
os.system(f"ffprobe {filename}")

# DO — argv form, no shell
subprocess.run(["ffprobe", filename], check=True, shell=False)
```

```go
// DO — Go
cmd := exec.Command("ffprobe", filename)  // argv form; no shell
err := cmd.Run()
```

```java
// DO — Java, ProcessBuilder (argv form, no shell)
ProcessBuilder pb = new ProcessBuilder("ffprobe", filename);
Process p = pb.start();
```

Avoid `shell=True` / `/bin/sh -c` unless the entire command string is trusted, and even then think twice.

### XSS

```javascript
// DON'T
element.innerHTML = userInput;
// In React:
<div dangerouslySetInnerHTML={{ __html: userInput }} />

// DO
element.textContent = userInput;
// In React, { userInput } is auto-escaped — safe by default
<div>{userInput}</div>
```

Template engines with auto-escaping: Jinja2 (Python), Razor (.NET), Thymeleaf (Java), Handlebars, Go `html/template`. Know when you've opted out (`{{{ raw }}}` in Handlebars, `\| safe` in Jinja, `Html.Raw` in Razor).

### NoSQL Operator Injection

The fix is schema validation, not type coercion.

```javascript
// DON'T — attacker posts {"email":"a@b","password":{"$ne":null}} → matches any user
db.users.findOne({ email: req.body.email, password: req.body.password });

// DO — validate the shape BEFORE the query, reject anything that isn't a string
import { z } from "zod";

const LoginSchema = z.object({
  email: z.string().email().max(320),
  password: z.string().min(1).max(1024),
});

const { email, password } = LoginSchema.parse(req.body);  // throws on mismatch
const user = await db.users.findOne({ email });
// then verify hash of `password` against user.password_hash
```

Type coercion (`String(req.body.email)`) is **not** a fix — it papers over the symptom inconsistently and teaches the wrong mental model. Validate the shape; reject the request.

Same principle for LDAP and XPath — validate types and escape special characters before composing the query.

### Server-Side Template Injection (SSTI)

Template engines evaluated on user input can execute arbitrary code. SSTI is a growing attack surface — especially in LLM-generated code that concatenates prompts into templates.

```python
# DON'T — user controls template content
from jinja2 import Template
Template("Hello " + user_input).render()   # attacker: {{ config.items() }}

# DO — user provides values, never the template
template = env.get_template("email.html.j2")
template.render(name=user_input)
```

### JWT — `alg:none` and Algorithm Confusion

```python
# DON'T — skips signature verification entirely
jwt.decode(token, options={"verify_signature": False})

# DON'T — explicitly accepts unsigned tokens (alg:none)
jwt.decode(token, options={"verify_signature": False}, algorithms=["none"])

# DON'T — accepts both symmetric and asymmetric → HS256/RS256 confusion
jwt.decode(token, key, algorithms=["HS256", "RS256"])

# DO — pin a single algorithm and verify signature, audience, and issuer
import jwt
payload = jwt.decode(
    token,
    key=public_key,
    algorithms=["RS256"],   # explicit allowlist; "none" is never acceptable
    audience="your-api",
    issuer="your-issuer",
)
```

Also defend against **HS256/RS256 confusion**: if a service accepts both symmetric and asymmetric algorithms, an attacker can sometimes sign an RS256 token using the public key as an HS256 secret (the verifier treats the public key as a shared secret because the algorithm is now HMAC). Pin to a single algorithm family per service. Note: PyJWT ≥ 2.0 already rejects `alg:none` unless you explicitly allowlist it — the footguns above show how the rejection gets bypassed in practice.

**Patterns:**
- Parameterize, don't concatenate — for SQL, NoSQL, LDAP, XPath, shell, templates, JWTs.
- Argv-form subprocess calls. Avoid `shell=True`.
- Auto-escaping template engines. Know when you've opted out.
- Validate types at the boundary (schema library — Pydantic, zod, Joi, class-validator, FluentValidation).

---

## A06 — Insecure Design

Design-level issues — no one-line fix. Look for these when designing a feature:

- **Rate limiting** on login, password reset, signup, expensive endpoints
- **Account lockout** or exponential backoff after failed logins (paired with unlock via email)
- **Idempotency keys** on payment/side-effecting endpoints to prevent replay
- **State machines** enforced server-side — users cannot skip "payment" to reach "fulfilled"
- **Abuse modeling** — how does a malicious user exploit this feature? (Free tier abuse, invitation spam, scraping)
- **Defense in depth** — no single control is the only thing between an attacker and the data
- **Threat modeling** — identify trust boundaries and attack surfaces before writing code

### Concrete Example — Checkout State Machine

A common A06 failure: a checkout endpoint accepts any order status from the client.

```typescript
// DON'T — client can POST {status:"fulfilled"} and skip payment
app.post("/orders/:id/status", requireAuth, async (req, res) => {
  await db.orders.update(req.params.id, { status: req.body.status });
});

// DO — server-enforced state machine, transitions via specific operations
const TRANSITIONS: Record<OrderStatus, OrderStatus[]> = {
  cart:       ["pending_payment", "abandoned"],
  pending_payment: ["paid", "failed", "abandoned"],
  paid:       ["fulfilled", "refunded"],
  fulfilled:  ["returned"],
  failed:     [],
  abandoned:  [],
  refunded:   [],
  returned:   [],
};

app.post("/orders/:id/pay", requireAuth, async (req, res) => {
  const order = await loadOrderForUser(req.params.id, req.user.id);  // ownership check
  if (!TRANSITIONS[order.status].includes("pending_payment")) {
    return res.status(409).json({ error: "invalid state" });
  }
  // Payment-specific logic: create charge, record idempotency key, transition atomically
  await chargeAndTransition(order, req.body.idempotency_key);
});
```

The invariant: **the server owns the state; the client requests specific operations, not arbitrary transitions.**

---

## A07 — Authentication Failures

### Passwords

- Enforce reasonable length (NIST 800-63B: min 8, recommend 12+). Don't force arbitrary complexity rules; do check against breach lists (Have I Been Pwned k-anonymity API).
- Hash with argon2id / bcrypt / scrypt (see A04 for concrete parameters).
- Rate-limit login. Lock accounts after repeated failures with user-notified unlock.

### Sessions & Tokens

- **Rotate session ID on login** (prevents session fixation).
- Invalidate session on logout and password change.
- JWTs: short TTL (minutes for access, days for refresh), server-side revocation list for refresh tokens, `alg` pinned to a single algorithm (see A05 — never `none`).
- MFA (TOTP, WebAuthn) available for admin/privileged accounts at minimum. WebAuthn/passkeys are phishing-resistant and increasingly practical.

### OAuth / OIDC Common Pitfalls

- **Always use PKCE** for public clients (SPAs, mobile). Required for OAuth 2.1.
- **Exact-match redirect URIs** — no wildcards, no partial matches. An attacker-controlled subdomain becomes an account takeover.
- **Use the `state` parameter** on every authorization request and verify it on return — CSRF protection.
- **Use `nonce`** for OIDC ID tokens and verify it — replay protection.
- **Verify the `aud` (audience) claim** — a token issued for service A should not authenticate to service B.
- **Verify the token signature with the issuer's JWKs** — and pin the issuer (`iss` claim).

### Account Enumeration

- Login, signup, and password reset return identical responses whether the email exists or not.
- Timing-equivalent: compare against a dummy hash even when the user doesn't exist, so response time doesn't leak existence.

---

## A08 — Software or Data Integrity Failures

### Untrusted Deserialization

```python
# DON'T — arbitrary code execution
import pickle
pickle.loads(user_supplied_bytes)

import yaml
yaml.load(user_input)                # without Loader=yaml.SafeLoader

# DO
import json
json.loads(user_input)               # JSON has no code-execution primitives
yaml.safe_load(user_input)           # or specify SafeLoader explicitly
```

Same family of footguns: Java `ObjectInputStream`, Ruby `Marshal.load`, PHP `unserialize`, .NET `BinaryFormatter` (obsolete since .NET 5, removed entirely in .NET 9). If you must deserialize complex types, use a format with a defined schema (Protobuf, JSON Schema + a validated parser).

### Update & Artifact Integrity

- Verify signatures on downloaded artifacts where available (Sigstore / cosign for containers and releases, GPG for older packages).
- If your app auto-updates or loads plugins, signature and hash verification are non-negotiable.
- CI artifacts (built images, release binaries) should be signed at build time and verified at deploy time.

---

## A09 — Security Logging & Alerting Failures

### Log

- Authentication events: login success/failure, MFA challenge, password change, session revoke
- Authorization denials (a 403 pattern against many endpoints is a probe)
- Admin and privileged actions (user role change, data export, deletion)
- Input validation failures on security-sensitive fields

### Don't log

- Passwords, tokens, API keys, session IDs, cookies, credit card numbers, full PII
- Raw request bodies on sensitive routes

```python
# DON'T
logger.info(f"login attempt: {request.json}")  # likely contains password

# DO
logger.info("login_attempt", extra={"email": email, "ok": success, "ip": ip})
```

- Scrub or redact at the logger level (structured logging + allowlist of fields).
- **Alerts** (not just passive monitoring): failed-login spikes, 4xx bursts, privilege changes, unusual data-egress volumes. An unmonitored log is a log that only attackers read.
- **Audit log integrity**: write to append-only or WORM storage; sign or checksum log entries for tamper-evidence if regulations require it.
- Retention: long enough to investigate. Regulatory drivers if applicable (PCI-DSS typically 12 months, HIPAA often 6 years, SOX 7 years).

---

## A10 — Mishandling of Exceptional Conditions

**New in 2025.** Covers improper error handling, failing open, uncaught exceptions, and resource leaks under abnormal conditions. (SSRF, which was A10:2021, moved into A01:2025.)

### DON'T

```python
# Swallowed exception — silently corrupts state
try:
    process_payment(order)
except Exception:
    pass  # ???

# Partial commit — order marked "paid" but charge may have failed
try:
    charge_card(card, amount)
    order.status = "paid"
    db.commit()
except PaymentError:
    order.status = "failed"
    db.commit()  # but what if charge_card partially succeeded?
```

```javascript
// Leaks internal details to attacker
app.get("/data", (req, res) => {
  try { /* ... */ }
  catch (err) { res.status(500).json({ error: err.stack }); }
});
```

### DO

```python
# Fail closed — complete rollback on any error
try:
    with db.transaction():   # auto-rollback on exception (SQLAlchemy, Django, psycopg all support this pattern; spelling varies)
        charge_result = charge_card(card, amount)
        order.status = "paid"
except PaymentError as e:
    logger.error("payment_failed", extra={"order": order.id, "error": str(e)})
    order.status = "failed"
    db.commit()
    raise  # don't swallow — let the caller handle
```

```python
# Resource cleanup with context managers (preferred over try/finally)
with open(path) as f:
    return parse(f.read())

# If try/finally is unavoidable:
f = None
try:
    f = open(path)
    return parse(f.read())
except FileNotFoundError:
    logger.warning("file_missing", extra={"path": path})
    return None
finally:
    if f:
        f.close()
```

```javascript
// Opaque error to client, full detail server-side
app.get("/data", (req, res) => {
  try { /* ... */ }
  catch (err) {
    logger.error(err);
    res.status(500).json({ error: "Internal error" });
  }
});
```

**Patterns:**
- **Fail closed, not open.** On error, deny access / abort the transaction. Never leave a system in a half-authorized or half-committed state.
- **Never swallow exceptions.** `except: pass` and empty `catch {}` hide bugs. At minimum: log, then re-raise or return an explicit error.
- **Complete rollback.** If step 3 of 5 fails, undo steps 1–2. Use database transactions, saga patterns, or compensating actions.
- **Release resources.** Context managers (`with`), `defer`, `using`, try-with-resources, or RAII. Uncaught exceptions that leak file handles, DB connections, or locks cause cascading failures under load.
- **Don't leak internals.** Error responses to clients: opaque message + status code. Stack traces, SQL errors, file paths, and class names go to the server log only.
- **Rate-limit and throttle.** Resource exhaustion from exceptional inputs (huge payloads, deep nesting, slow queries) is a DoS vector. Set limits and enforce them at the boundary.

---

## Cross-Cutting: Input Validation

A lot of the Top 10 simplifies if you validate at the boundary:

```python
from pydantic import BaseModel, EmailStr, conint

class CreateUser(BaseModel):
    email: EmailStr
    age: conint(ge=13, le=130)
    # role deliberately absent — set server-side
    model_config = {"extra": "forbid"}  # reject unknown fields
```

- Parse, don't validate-after-the-fact. Reject unknown fields.
- Type, length, format, range — always. Allowlist over blocklist.
- Re-validate after every transformation (decoded, decompressed, deserialized).

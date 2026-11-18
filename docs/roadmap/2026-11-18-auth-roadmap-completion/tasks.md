---
estado: en-curso
verificacion: obligatoria
---

# Auth roadmap completion — canonical implementation ledger

> **Ledger canónico**: the authoritative task progress record for this initiative.

Source: user asked to implement everything still open in the auth completeness
roadmap, explicitly including the enterprise wave (2026-11-18, "Todo, incluido
enterprise"). Base: `feat/extension-points` (PR #79, CI green). Work branch:
`feat/auth-roadmap-completion`. Every feature is **opt-in** (disabled by
default) so existing installations keep their behaviour.

## Resumen de progreso

| Fase | Completadas | Total |
|---|---:|---:|
| Fase 0 — shared foundation | 1 | 1 |
| Fase 1 — factors and accounts | 0 | 5 |
| Fase 2 — product and compliance | 0 | 3 |
| Fase 3 — API and regulated deployments | 0 | 5 |
| Fase 4 — organizations and enterprise SSO | 0 | 3 |
| Fase 5 — own identity provider | 0 | 1 |
| Fase 6 — integration and final gate | 0 | 1 |

| Task | Observable acceptance | Status |
|---|---|---|
| T-00 JOSE foundation | JWK thumbprint (RFC 7638 vector), JWK↔PEM, RS/ES 256-512 sign/verify, no `none`/HMAC/`crit`, HTTPS JWKS with cache + throttled refresh | Completed |
| T-01 HMAC authenticator | Signed requests (method, path, timestamp, nonce, body hash) authenticate; replay, skew, tamper and revoked keys rejected | Pending |
| T-02 Trusted devices for every 2FA action | Email2FA / Webauthn2FA honour an explicit "trust this device" like Totp2FA | Pending |
| T-03 Single-factor password length (NIST 800-63B-4) | Opt-in longer minimum when the account has no second factor | Pending |
| T-04 SMS 2FA | Phone enrolment + verified code login action through a replaceable sender; disabled by default | Pending |
| T-05 LDAP | Bind-based credential check, JIT provisioning and group mapping behind a replaceable connection | Pending |
| T-06 CAPTCHA | Replaceable verifier (Turnstile, hCaptcha, reCAPTCHA) enforced on configured auth forms | Pending |
| T-07 Consent / terms | Versioned consent records, required at registration, re-acceptance on version change, exported | Pending |
| T-08 Impersonation | Audited, permission + step-up gated, protected targets, sensitive actions blocked, clean stop | Pending |
| T-09 Tamper-evident audit log | Hash-chained audit rows and `auth:audit verify` pinpointing the first broken link | Pending |
| T-10 Outbound webhooks | Signed lifecycle event deliveries, SSRF guard, persisted retries | Pending |
| T-11 Token introspection (RFC 7662) | Authenticated clients learn active/inactive state of access, JWT and refresh tokens | Pending |
| T-12 DPoP (RFC 9449) | Proof-bound JWT access/refresh tokens; unbound or replayed proofs rejected | Pending |
| T-13 OIDC back-channel / RP-initiated logout | Verified logout tokens end the matching sessions; logout can end the IdP session | Pending |
| T-14 Organizations (multi-tenancy) | Organizations, memberships, roles, invitations and org-scoped authorization; global RBAC untouched | Pending |
| T-15 Enterprise SSO (SAML + OIDC per organization) | Domain discovery, verified assertions / ID tokens, JIT provisioning into the organization | Pending |
| T-16 SCIM 2.0 provisioning | Org-scoped Users/Groups endpoints with bearer tokens, RFC 7644 errors, cannot touch other orgs | Pending |
| T-17 OpenID Connect provider | Discovery, JWKS, authorize (code + PKCE), token, userinfo, revoke, end-session, client registry | Pending |
| T-18 Integration | Merged branches, regenerated baseline, full suite + all gates, docs nav, CHANGELOG, review | Pending |

## Fase 0 — shared foundation

### T-00 - JOSE foundation
- **Estado**: completado
- **Archivos**: `src/Libraries/Jose/{Base64Url,Jwk,Jws,HttpJwksProvider}.php`, `src/Interfaces/JwksProviderInterface.php`, `src/Exceptions/JoseException.php`, `src/Config/Services.php` (`jwksProvider`), `tests/Libraries/Jose/JoseTest.php`
- **Verificación**: `tests/Libraries/Jose/JoseTest.php` -> GREEN 26 tests, 66 assertions; PHPStan (scoped) 0 errors; deptrac 0 violations; scoped CS clean.
- **RED**: first run failed 5 ES* round trips (ECDSA length unit) and accepted a `[]` JSON header as an object; both fixed.

**Criterios de aceptación:**
  - [x] JWK thumbprint (RFC 7638 vector), JWK↔PEM, RS/ES sign/verify, forbidden algorithms rejected, HTTPS JWKS with cache and throttled refresh

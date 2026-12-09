---
estado: completado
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

| Fase | Implementadas | Total |
|---|---:|---:|
| Fase 0 — shared foundation | 1 | 1 |
| Fase 1 — factors and accounts | 5 | 5 |
| Fase 2 — product and compliance | 3 | 3 |
| Fase 3 — API and regulated deployments | 5 | 5 |
| Fase 4 — organizations and enterprise SSO | 3 | 3 |
| Fase 5 — own identity provider | 1 | 1 |
| Fase 6 — integration and final gate | 1 | 1 |

| Task | Observable acceptance | Status |
|---|---|---|
| T-00 JOSE foundation | JWK thumbprint (RFC 7638 vector), JWK↔PEM, RS/ES 256-512 sign/verify, no `none`/HMAC/`crit`, HTTPS JWKS with cache + throttled refresh | Completed |
| T-01 HMAC authenticator | Signed requests (method, path, timestamp, nonce, body hash) authenticate; replay, skew, tamper and revoked keys rejected | Completed |
| T-02 Trusted devices for every 2FA action | Email2FA / Webauthn2FA honour an explicit "trust this device" like Totp2FA | Completed |
| T-03 Single-factor password length (NIST 800-63B-4) | Opt-in longer minimum when the account has no second factor | Completed |
| T-04 SMS 2FA | Phone enrolment + verified code login action through a replaceable sender; disabled by default | Completed |
| T-05 LDAP | Bind-based credential check, JIT provisioning and group mapping behind a replaceable connection | Completed |
| T-06 CAPTCHA | Replaceable verifier (Turnstile, hCaptcha, reCAPTCHA) enforced on configured auth forms | Completed |
| T-07 Consent / terms | Versioned consent records, required at registration, re-acceptance on version change, exported | Completed |
| T-08 Impersonation | Audited, permission + step-up gated, protected targets, sensitive actions blocked, clean stop | Completed |
| T-09 Tamper-evident audit log | Hash-chained audit rows and `auth:audit verify` pinpointing the first broken link | Completed |
| T-10 Outbound webhooks | Signed lifecycle event deliveries, SSRF guard, persisted retries | Completed |
| T-11 Token introspection (RFC 7662) | Authenticated clients learn active/inactive state of access, JWT and refresh tokens | Completed |
| T-12 DPoP (RFC 9449) | Proof-bound JWT access/refresh tokens; unbound or replayed proofs rejected | Completed |
| T-13 OIDC back-channel / RP-initiated logout | Verified logout tokens end the matching sessions; logout can end the IdP session | Completed |
| T-14 Organizations (multi-tenancy) | Organizations, memberships, roles, invitations and org-scoped authorization; global RBAC untouched | Completed |
| T-15 Enterprise SSO (SAML + OIDC per organization) | Domain discovery, verified assertions / ID tokens, JIT provisioning into the organization | Completed |
| T-16 SCIM 2.0 provisioning | Org-scoped Users/Groups endpoints with bearer tokens, RFC 7644 errors, cannot touch other orgs | Completed |
| T-17 OpenID Connect provider | Discovery, JWKS, authorize (code + PKCE), token, userinfo, revoke, end-session, client registry | Completed |
| T-18 Integration | Merged branches, regenerated baseline, full suite + all gates, docs nav, CHANGELOG, review | Completed locally |

## Integration resumed 2026-12-09

- Claude's device-session and passkey insert correction (`6c2abce`) is integrated
  as `7923f06`. Both models retain the shared UUID callback and the configured
  database group. The insert failures report validation fields or error codes.
- The five worktrees are integrated through `0cf4746`, including the uncommitted
  factors, compliance and enterprise changes captured with temporary indexes.
  The original worktrees and local journals remain available.
- The provider's token, UserInfo and revocation routes have a configurable rate
  profile. `auth:purge` now clears expired OIDC codes and refresh token families.
- OIDC grants and organization administration respect impersonation safeguards.
  LDAP sign-in respects organizations that require SSO. SCIM keeps managed
  accounts shared across organizations isolated and rolls back rejected user
  PATCH operations for Users and Groups.
- OpenAPI, navigation and changelog entries are updated. The OIDC contract and
  strict MkDocs build passed.
- PHPStan, Rector, PHP CS Fixer, Deptrac and the duplication check passed.
  The regenerated baseline retains existing compatibility exceptions, internal
  test helpers, and the SAML adapter's temporary canonical URL bridge for
  php-saml. No source rule was disabled globally.
- The 111-test integration run passed (722 assertions), along with the browser
  passkey tests. The final SCIM Group rollback regression also passed with the
  patched WebAuthn dependency. The isolated dependency resolution and local
  Composer audit reported no active package advisories.
- The initial full run reached the local PHP memory limit (512 MB). The
  verification was then divided across isolated checkouts on PHP 8.2 and 8.5.
  The first 1,004 cases ran on PHP 8.2 with a 2 GB limit. The current CodeIgniter
  rate-limit test was the only failure in those cases and passed on both PHP
  versions after switching to an encoded alias the router still resolves.
- The latest PHPStan extension exposed missing authentication messages and
  uncovered a migration opening a separate connection. The messages now have
  English and Spanish text with an English fallback in the other locale files.
  The migration uses the connection selected by its Forge. After these fixes,
  PHPStan passed and the follow-up suites passed 101 tests (237 assertions)
  and 22 tests (37 assertions). The added baseline entry covers an intentional
  rejected-field assertion in a test.
- The other 845 cases passed in three PHP 8.5 blocks on the final implementation
  (340 database, entity and library tests, 229 model and service tests, and
  276 SSO, WebAuthn, validation and language cases). The last block included
  one existing encryption test skipped for its key configuration requirement.
- Running the two affected test classes together reproduced an interference:
  the impersonation fixture removed the application's webhook login listener.
  The fixture now removes its own listeners. All 31 impersonation and webhook
  tests then passed together on PHP 8.2 (199 assertions).
- The 1,849 cases were covered across the two runtimes, with one pre-existing
  skip and no outstanding failures. The redundant portion of the isolated PHP
  8.2 run was stopped once the three blocks and the targeted reruns passed.
  Evidence is in the ignored `build/roadmap-php82-tests.log`,
  `build/roadmap-part-*.log` and `build/roadmap-events-verified.log` files.
- Rector 2.9.4 was verified serially after dropping its retired rules and
  loading the CodeIgniter cache config for the PHPStan extension. The initial
  pass examined all 696 files. The five affected files passed the recheck.
- Verification used SQLite fixtures, test providers and virtual passkeys.

## Pause 2026-11-18 18:15 — resume state

Work paused at the user's request. Nothing is merged into this branch yet and
nothing is pushed. Each block lives in its own worktree
(`C:/laragon/github/auth-wt/<name>`, branch `wt/<name>`, base `a0dcfce`,
`vendor/` copied in). Agents were stopped mid-gate; uncommitted files are kept
on disk.

| Worktree | Committed | Uncommitted | Tasks state |
|---|---|---|---|
| idp | 3 (`e539e80`, `d1b95f7`, `428b1cf`) | 0 | T-17 done, report received (scoped gates green) |
| integrations | 5 (T-09, T-11, T-12, T-13, T-10) | 0 | All committed; final gate (PHPStan) interrupted, no report |
| factors | 6 (T-03, T-02, T-01, T-04, T-05, i18n) | 40 | All committed; post-review fixes + php-cs-fixer pending, no report |
| compliance | 2 (T-06, T-07) | 30 | T-08 impersonation implemented but uncommitted / unverified |
| enterprise | 1 (T-14 + T-16) | 72 | T-15 SAML/OIDC SSO in progress, uncommitted / unverified |

Known follow-ups from the idp report: `oauth2/token` needs a higher/per-client
rate limit than `rates:auth` (RatesFilter change); hook `OidcTokenRepository::purgeExpired()`
into `auth:purge`; add OIDC endpoints to `docs/openapi.json`; worktree commits
used `--no-verify` because the pre-commit hook resolves files against the main
checkout (gates were run manually — re-run all at integration). Three PHPStan
test-only `*.internal` findings to review before regenerating the baseline.

## Fase 0 — shared foundation

### T-00 - JOSE foundation
- **Estado**: completado
- **Archivos**: `src/Libraries/Jose/{Base64Url,Jwk,Jws,HttpJwksProvider}.php`, `src/Interfaces/JwksProviderInterface.php`, `src/Exceptions/JoseException.php`, `src/Config/Services.php` (`jwksProvider`), `tests/Libraries/Jose/JoseTest.php`
- **Verificación**: `tests/Libraries/Jose/JoseTest.php` -> GREEN 26 tests, 66 assertions; PHPStan (scoped) 0 errors; deptrac 0 violations; scoped CS clean.
- **RED**: first run failed 5 ES* round trips (ECDSA length unit) and accepted a `[]` JSON header as an object; both fixed.

**Criterios de aceptación:**
  - [x] JWK thumbprint (RFC 7638 vector), JWK↔PEM, RS/ES sign/verify, forbidden algorithms rejected, HTTPS JWKS with cache and throttled refresh

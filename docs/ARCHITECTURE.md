# Architecture — Multi-Tenant SaaS Backend

## 1. The problem

One deployment serves many customers. The absolute requirement: **customer A must never, under any
circumstance, see customer B's data.** A single breach of that rule ends the company — not
metaphorically; it is a contract violation, a GDPR incident, and a headline.

The hard part is not writing `WHERE tenant_id = ?`. It is guaranteeing that it is *never forgotten*,
across every query, every developer, every year of the codebase's life, including the reporting
endpoint someone writes with raw SQL and the scheduled job that has no HTTP request behind it.

## 2. Choosing an isolation strategy

| Strategy | Isolation | Operational cost | Verdict |
|---|---|---|---|
| Database per tenant | Strongest | N databases to migrate, back up, monitor, pool | Impossible past a few hundred tenants |
| Schema per tenant | Strong | N schema migrations; catalog degrades in the thousands | Viable to mid-scale, painful beyond |
| Shared schema + `tenant_id` | Weakest — one forgotten clause leaks | One migration, one pool, one backup | Cheap, and dangerous on its own |
| **Shared schema + `tenant_id` + RLS** | **Enforced by the database** | Same as shared | **Chosen** |

The objection to a shared schema is entirely legitimate: application-level filtering is one missing
`WHERE` clause away from a breach. **Row-level security answers it directly** — the predicate is
attached to the *table*, so it applies to every statement from every code path, including the ones
nobody has written yet.

## 3. How isolation actually works

```
   1. Client sends:  Authorization: Bearer <JWT>
                          │
   2. BearerTokenAuthenticationFilter verifies the RS256 signature
                          │        (a forged tid claim fails here)
                          ▼
   3. TenantFilter reads the "tid" claim from the VERIFIED token
                          │        → TenantContext (ThreadLocal) + MDC
                          ▼
   4. Service layer runs. @PreAuthorize checks the ROLE.
                          │
                          ▼
   5. TenantAwareDataSource.getConnection()
                          │        SELECT set_config('app.current_tenant', ?, false)
                          ▼
   6. Postgres applies the RLS policy to EVERY statement on that connection:
                          │        USING (tenant_id = current_setting('app.current_tenant', true))
                          ▼
   7. connection.close() → RESET app.current_tenant → back to the pool clean
```

### Why the tenant comes from the token, never a header

`X-Tenant-Id` is fully caller-controlled. Anyone could set it to another customer's id, and since
every control below step 3 trusts the tenant context, that single header would walk them into another
customer's data. Reading `tid` from the signed JWT means the value is covered by the signature and
cannot be altered without the private key.

### Why a DataSource wrapper, not just a Hibernate `@Filter`

A Hibernate filter appends `WHERE tenant_id = ?` to **entity queries only**. It does not apply to:

- native SQL (`@Query(nativeQuery = true)`)
- `JdbcTemplate` calls
- a reporting endpoint someone writes next quarter
- anything a future developer adds without knowing the filter exists

Setting the variable at the **connection** level means the predicate applies to every statement that
connection will ever execute. `TenantIsolationTest#nativeQueriesAreAlsoIsolated` runs
`SELECT count(*) FROM project` with no `WHERE` clause at all and still sees only the caller's rows.

### Why two database roles

This is the detail that makes the whole thing real rather than decorative:

> **Postgres bypasses RLS for superusers, and for the table owner unless `FORCE ROW LEVEL SECURITY`
> is set.**

Migrations must run as an owner (they create tables and policies). If the application then used
those same credentials, **every policy would be silently inert** — queries would succeed, tests would
pass, and cross-tenant reads would go completely unnoticed. It is a security control that fails open
and quietly.

So:

| Purpose | Role | Privileges |
|---|---|---|
| Flyway migrations | `postgres` | owner: DDL, creates policies |
| Application runtime | `saas_app` | `SELECT/INSERT/UPDATE/DELETE` only — **subject to RLS** |

`FORCE ROW LEVEL SECURITY` is also set on every tenant table, so even a connection that somehow
arrives as the owner is still filtered.

### Fail closed, not open

```sql
USING (tenant_id = current_setting('app.current_tenant', true))
```

The `true` is the MISSING_OK flag: an unset variable yields `NULL` rather than an error, and
`tenant_id = NULL` is never true. So a code path that forgets to establish a tenant — a scheduled
job, a message listener, a new endpoint — **sees zero rows, not every row.** The failure mode is an
empty page, not a data breach. `TenantIsolationTest#missingTenantContextReturnsNoRows` asserts it.

### `USING` and `WITH CHECK` are both required

- `USING` controls which rows are **visible** (SELECT / UPDATE / DELETE)
- `WITH CHECK` controls which rows may be **written** (INSERT / UPDATE)

`USING` alone would let a tenant read only their own rows but **insert a row belonging to someone
else** — a write-side leak that a read-only test suite would never catch.
`TenantIsolationTest#writesCannotForgeAnotherTenant` covers it.

### Connection pooling is a trap

HikariCP's `close()` returns the connection to the pool. Without an explicit `RESET`, a connection
still carrying tenant A's setting could be handed to a request for tenant B — and if that request
failed to set its own tenant, it would read A's data. `TenantAwareDataSource` proxies `close()` to
reset the variable, making the leak impossible rather than unlikely.

## 4. The transaction-ordering trap

The subtlest bug in this codebase, worth understanding because the code *looks* correct:

```java
@Transactional
public TokenPair login(String tenantId, ...) {
    tenants.findById(tenantId);           // ← connection acquired HERE, with NO tenant
    return TenantContext.callAs(tenantId, () ->
        users.findByEmail(email));        // ← too late. Same connection. Still no tenant.
}
```

Hibernate acquires its JDBC connection **lazily**, on the first statement of a transaction, then
reuses it for the remainder. `TenantAwareDataSource` binds the tenant at *acquisition*. Setting the
context one statement later has no effect for the rest of the transaction.

The symptom: every RLS policy matches nothing, the user lookup returns empty, and login fails with
"Invalid credentials" for a perfectly valid password.

**Rule: the tenant must be established BEFORE the transaction that needs it begins.**
`TenantScopedAuthOperations` exists solely to enforce that — its methods are transactional and live
in a separate bean, so callers must cross the Spring proxy boundary and can wrap the whole
transaction in `TenantContext.callAs(...)`.

## 5. Authentication

```
   POST /api/auth/login
      → verify BCrypt(12) password
      → issue RS256 JWT       (15 min, stateless, NOT revocable)
      → issue refresh token   (30 days, hashed in DB, IS revocable)
                              family_id = new UUID (one per login/device)

   POST /api/auth/refresh
      → parse tenant from the token prefix
      → look up by SHA-256 hash
      → if already used  → REUSE DETECTED → revoke the entire family
      → else consume it and issue a replacement in the SAME family
```

### The access/refresh split

A JWT is verified by signature alone, so it **cannot be revoked** — once issued it is valid until it
expires, whatever happens to the account. Its lifetime *is* the revocation window, hence 15 minutes.
The long-lived credential is the refresh token, which lives in the database and can be killed
instantly. Statelessness where it buys scale; server-side state where it buys control.

### Rotation with reuse detection

```
Attacker steals refresh token R1. Both parties now hold a valid R1.

  Without rotation:      both refresh forever. The theft is never detectable.
  Rotation only:         whoever refreshes first gets R2; the other is rejected.
                         The victim is logged out, THE ATTACKER KEEPS A LIVE SESSION,
                         and nobody learns a theft occurred.
  + Reuse detection:     a second use of R1 proves duplication → revoke the whole family.
                         Both sessions die. The user re-authenticates. The attacker is out.
```

The replay is the signal, and it cannot happen in normal operation: a real client discards a refresh
token the instant it exchanges it. `RefreshTokenRotationTest#tokenReuseRevokesTheWholeFamily`
asserts that the victim's *still-valid* R2 dies too — revoking only the replayed token would leave
the attacker's other tokens live.

**One family per login**, so compromising a laptop session does not sign the user out of their phone.

### The tenant prefix on refresh tokens

`refresh_token` is under RLS, so looking a token up needs a tenant context — but the caller has not
authenticated yet and has no verified tenant. The token therefore carries its own tenant as a prefix
(`acme.<256 bits of SecureRandom>`), making it self-describing. Safe: a tenant id is not a secret,
and the random suffix is what actually authenticates.

### Hash choices are deliberate and different

| Secret | Hash | Why |
|---|---|---|
| Password | BCrypt, strength 12 | Low-entropy human input. Slowness is the defence. |
| Refresh token | SHA-256 | 256 bits of `SecureRandom` — already infeasible to brute force. BCrypt would add latency to every refresh and buy nothing. |

Matching the hash to the entropy of the input is the point.

## 6. Authorisation vs isolation — two controls, not one

```
                     Can this user perform this action?   ← RBAC   (@PreAuthorize)
                     Which rows can this user even see?   ← RLS    (database policy)
```

Neither substitutes for the other:

- **RBAC without isolation:** an admin of tenant B deletes tenant A's project. They *are* an admin.
- **Isolation without RBAC:** a VIEWER deletes their own tenant's data.

`ApiEndToEndTest#cannotDeleteAnotherTenantsProject` uses a genuine OWNER token for the wrong tenant —
RBAC alone would allow it; only isolation stops it.

### Role hierarchy

Privilege is modelled as implication (`OWNER ⊃ ADMIN ⊃ MEMBER ⊃ VIEWER`) and expanded into concrete
authorities **at token-issue time**. So `@PreAuthorize("hasRole('MEMBER')")` suffices, instead of
`hasAnyRole('OWNER','ADMIN','MEMBER')` — the version that silently goes wrong the moment a role is
added.

## 7. Information disclosure in error responses

Error responses are an information channel. In a multi-tenant system, a slightly-too-helpful message
is a data leak in miniature.

| Situation | Response | Reasoning |
|---|---|---|
| Another tenant's resource id | **404**, never 403 | 403 would confirm the id exists somewhere — a cross-tenant existence oracle |
| Wrong password | 401 "Invalid credentials" | Identical to unknown-user, or login becomes an account-enumeration oracle |
| Unknown user | 401 "Invalid credentials" | (same message, deliberately) |
| Insufficient role | 403 | Correct here: the caller is authenticated and the resource *is* theirs |
| Token reuse | 401 "Session Revoked" | Distinct so a client SDK re-authenticates instead of refresh-looping against a dead family |

## 8. Auditing

`AuditService` writes with `REQUIRES_NEW`. This is the load-bearing decision: an audit entry must
survive the rollback of the operation it describes, and the operations most worth auditing are
exactly the ones that fail. A denied access rolls back its transaction — if the audit write shared
it, the security log would contain **successes only**, which is precisely the log an attacker would
choose.

The cost: an entry may describe an operation that ultimately failed. That is the right direction to
err — an extra entry is noise, a missing one is a blind spot.

`AuditEntry` has no setters and no update path. An audit log that can be edited is not an audit log.

## 9. Indexing

Every tenant-scoped index leads with `tenant_id`. Since every query is implicitly filtered by tenant,
an index that does not start with it cannot serve that predicate, and the planner scans other
tenants' rows before discarding them — slower *and* a bigger blast radius if a policy ever fails.

```sql
CREATE INDEX idx_project_tenant ON project (tenant_id, created_at DESC);
CREATE INDEX idx_project_tenant_status ON project (tenant_id, status) WHERE deleted_at IS NULL;
```

## 10. Known limitations

- **RLS costs some query performance.** The policy predicate is added to every plan. Usually
  negligible, occasionally not — the fix is composite indexes leading with `tenant_id`, which are
  already in place.
- **The signing key is generated at startup**, so tokens do not survive a restart. Production would
  use a KMS or mounted secret with a published JWKS and overlapping rotation.
- **No tenant-level rate limiting.** App 1 in this portfolio is exactly that component; combining
  them would mean tagging the limiter's policies by tenant plan.
- **No per-user permissions**, only per-tenant roles. Resource-level ACLs would need a separate
  grants table, also under RLS.
- **The `tenant` table is not under RLS** by necessity: login must resolve a tenant before a context
  can exist. It holds no customer data.

## 11. Decision summary

| Decision | Alternative rejected | Reasoning |
|---|---|---|
| Shared schema + RLS | database/schema per tenant | One migration and one pool, with isolation still enforced by the database |
| Connection-level `set_config` | Hibernate `@Filter` alone | A filter misses native SQL, JdbcTemplate, and every future code path |
| Two DB roles | one role for everything | Owners and superusers bypass RLS — one role makes every policy silently inert |
| `FORCE ROW LEVEL SECURITY` | plain `ENABLE` | Otherwise an owner connection bypasses the policies |
| `current_setting(..., true)` | strict form | Unset tenant → NULL → zero rows. Fails closed. |
| `USING` **and** `WITH CHECK` | `USING` only | Otherwise a tenant can insert rows into another tenant |
| `RESET` on connection close | rely on the next borrower | Pooled connections would carry a stale tenant |
| Tenant from JWT claim | `X-Tenant-Id` header | A caller-controlled header defeats every control below it |
| Plain `ThreadLocal` | `InheritableThreadLocal` | Silent propagation into async threads means a *stale* tenant — a cross-tenant leak |
| Separate transactional bean | `@Transactional` on the outer method | The tenant must be set before the connection is acquired |
| Refresh rotation + reuse detection | rotation alone | Rotation logs the victim out; only detection evicts the attacker |
| Family-scoped revocation | revoke one token | Otherwise the attacker's other tokens stay live |
| Tenant prefix in refresh token | extra API parameter | The token must be self-describing to be looked up under RLS |
| SHA-256 for tokens, BCrypt for passwords | one hash for both | Match the hash cost to the entropy of the input |
| RS256 | HS256 | Verifiers need only the public key and cannot mint tokens |
| 404 for foreign resources | 403 | 403 confirms existence across a tenant boundary |
| Audit in `REQUIRES_NEW` | same transaction | Otherwise failed operations vanish from the security log |
| Soft delete | hard delete | Preserves the audit trail and makes recovery possible |

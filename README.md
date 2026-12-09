# Multi-Tenant SaaS Backend

A B2B SaaS backend where **tenant isolation is enforced by PostgreSQL row-level security**, not by
remembering to write `WHERE tenant_id = ?`. Plus OAuth2 JWT authentication with **refresh token
rotation and reuse detection**, a role hierarchy, an append-only audit trail, and per-tenant feature
flags.

Spring Boot 3.5, Java 21, Spring Security, PostgreSQL RLS, Flyway.
**50 tests, all passing** — including a suite that actively attacks the tenant boundary.

---

## What it is

The backend of a typical B2B product: many customer organisations, many users per organisation,
shared infrastructure. Users log in, get tokens, and act on their organisation's resources.

## The problems it solves

### 1. One forgotten `WHERE` clause is a company-ending breach

Application-level tenant filtering means correctness depends on every developer, in every query,
forever:

```java
// Correct
projectRepository.findByTenantIdAndStatus(tenantId, status);

// One line, added under deadline, by someone new. Now every customer sees every other customer.
projectRepository.findByStatus(status);
```

It also does not cover native SQL, `JdbcTemplate`, a reporting endpoint written next quarter, or a
scheduled job with no request behind it.

**Row-level security moves the predicate onto the table**, so it applies to every statement from
every code path:

```sql
CREATE POLICY tenant_isolation_project ON project
    USING      (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
```

**Not one repository method in this codebase takes a tenant id, and not one query contains a tenant
predicate.** The isolation tests still pass — because Postgres enforces it.

### 2. The control that silently disables itself

> Postgres bypasses RLS for superusers, and for the table owner unless `FORCE ROW LEVEL SECURITY`.

Migrations must run as an owner. If the application used those same credentials, **every policy would
be silently inert** — queries succeed, tests pass, cross-tenant reads go unnoticed. A security
control that fails open and quietly.

So there are two roles: `postgres` for Flyway, and a restricted `saas_app` for the runtime. The test
suite is configured the same way, because a test connecting as superuser would be validating a system
in which every policy is switched off — and it would pass.

### 3. Rotation alone does not evict an attacker

```
Attacker steals refresh token R1. Both parties hold a valid R1.

  Without rotation:      both refresh forever. The theft is never detectable.
  Rotation only:         whoever refreshes first wins. The victim is logged out,
                         THE ATTACKER KEEPS A LIVE SESSION, and nobody finds out.
  + Reuse detection:     a second use of R1 proves duplication → revoke the whole family.
                         Both sessions die; the user re-authenticates; the attacker is out.
```

A legitimate client discards a refresh token the moment it exchanges it, so a replay cannot happen in
normal operation — it *is* the signal.

### 4. Error messages leak across the boundary

Returning `403 Forbidden` for another tenant's resource id confirms the id exists somewhere, turning
the endpoint into a cross-tenant existence oracle. This API returns `404` so "not yours" and "not
real" are indistinguishable.

---

## How isolation works

```
  Authorization: Bearer <JWT>
        │
   BearerTokenAuthenticationFilter — verifies RS256 signature  (a forged tid dies here)
        │
   TenantFilter — reads "tid" from the VERIFIED token → TenantContext + MDC
        │
   @PreAuthorize — checks the ROLE            ← authorisation
        │
   TenantAwareDataSource.getConnection()
        │   SELECT set_config('app.current_tenant', ?, false)
        ▼
   Postgres applies the RLS policy to EVERY statement  ← isolation
        │
   connection.close() → RESET → back to the pool clean
```

Authorisation and isolation are **two different controls**. RBAC without isolation lets an admin of
tenant B delete tenant A's project — they *are* an admin. Isolation without RBAC lets a VIEWER delete
their own tenant's data.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full model and decision log.

---

## Quick start

```bash
docker compose up --build      # Postgres (with the restricted role) + the service

# log in
curl -X POST localhost:8084/api/auth/login -H 'Content-Type: application/json' \
  -d '{"tenantId":"acme","email":"owner@acme.com","password":"..."}'
# → {"accessToken":"eyJ...","refreshToken":"acme.xk3...","expiresIn":900}

# use it
curl localhost:8084/api/projects -H "Authorization: Bearer $ACCESS"

# rotate
curl -X POST localhost:8084/api/auth/refresh -H 'Content-Type: application/json' \
  -d '{"refreshToken":"acme.xk3..."}'

# replay the OLD token → 401 "Session Revoked", and the whole family dies
```

### Tests

```bash
mvn clean verify      # 50 tests; Testcontainers starts Postgres with the restricted role
```

> On Colima, point Testcontainers at its socket once:
> ```bash
> echo 'docker.host=unix\:///'"$HOME"'/.colima/default/docker.sock' > ~/.testcontainers.properties
> ```

---

## Java & engineering principles demonstrated

### Security engineering

| Control | Implementation | Why this way |
|---|---|---|
| Tenant isolation | Postgres RLS via connection-level `set_config` | Applies to native SQL and `JdbcTemplate`, which a Hibernate `@Filter` does not |
| Fail-closed default | `current_setting(..., true)` → NULL → zero rows | A forgotten tenant context yields an empty page, not a data breach |
| Write-side isolation | `WITH CHECK` as well as `USING` | `USING` alone lets a tenant *insert* rows into another tenant |
| Privilege separation | `postgres` for migrations, `saas_app` at runtime | Owners bypass RLS — one role makes every policy inert |
| Defence in depth | `FORCE ROW LEVEL SECURITY` | Filters even an owner connection |
| Tenant authenticity | `tid` claim from the signed JWT | A caller-controlled header defeats everything below it |
| Password storage | BCrypt, strength 12 | Slow by design; the default 10 was chosen for older hardware |
| Token storage | SHA-256 of a 256-bit `SecureRandom` value | Matches hash cost to input entropy; BCrypt would add latency and buy nothing |
| Token revocation | Family-scoped, on reuse detection | Revoking one token leaves the attacker's others live |
| Enumeration resistance | Identical 401 for wrong password and unknown user; 404 for foreign ids | Error responses are an information channel |
| Auditability | `REQUIRES_NEW`, append-only entity | A failed operation must still appear in the security log |

### Java 21 & framework

| Feature | Where | Why |
|---|---|---|
| **Records as `InvocationHandler`** | `TenantAwareDataSource.ResetOnCloseConnection` | `Connection` has 50+ methods; only `close()` needs new behaviour. A proxy avoids delegating the rest by hand. |
| **Records** | `TokenPair`, DTOs, `FeatureFlag.Key` | Immutable value objects with structural equality |
| **Enum with behaviour** | `Role.isAtLeast`, `Role.authorities()` | The hierarchy lives on the type, expanded once at token issue |
| **Text blocks** | JPQL and SQL | Readable multi-line queries |
| **`HexFormat`** | token hashing | JDK 17+ replacement for hand-rolled hex loops |
| **`ThreadLocal`, deliberately not `InheritableThreadLocal`** | `TenantContext` | Silent propagation into async threads means a *stale* tenant — a cross-tenant leak |
| **`DelegatingDataSource`** | tenant binding | Extends Spring's own abstraction instead of reimplementing `DataSource` |

### Three framework traps hit, diagnosed, and fixed

These are the ones that produce code which *looks* correct and silently does not work. All three have
regression tests.

**1. Lazy connection acquisition beats tenant context.**
```java
@Transactional
public TokenPair login(String tenantId, ...) {
    tenants.findById(tenantId);              // connection acquired HERE, with NO tenant
    return TenantContext.callAs(tenantId, () -> users.findByEmail(email));   // too late
}
```
Hibernate acquires its connection on the first statement and reuses it. Every RLS policy then matched
nothing, and login failed with "Invalid credentials" for a valid password.
**Fix:** `TenantScopedAuthOperations` — a separate bean, so the tenant is set before the transaction
starts.

**2. A `Filter` `@Component` is auto-registered into the servlet chain.**
Spring Boot registered `TenantFilter` globally *and* it was added to the security chain. Running
first, before authentication, it set nothing — and `OncePerRequestFilter` then marked the request
filtered, so the correctly-ordered invocation was **skipped entirely**.
**Fix:** not a `@Component`; instantiated explicitly in `SecurityConfiguration`.

**3. `UsernamePasswordAuthenticationFilter` is the wrong anchor for a JWT API.**
`addFilterAfter(tenantFilter, UsernamePasswordAuthenticationFilter.class)` places the filter *before*
`BearerTokenAuthenticationFilter`, so the SecurityContext is still empty.
**Fix:** anchor on `BearerTokenAuthenticationFilter`.

### Data & SQL

- **RLS policies** with both `USING` and `WITH CHECK`
- **`set_config(?, ?, false)`** rather than `SET app.current_tenant = '...'` — `SET` takes no bind
  parameters, so the naive version concatenates a tenant id into SQL text: an injection sink
- **Composite indexes leading with `tenant_id`** — an index that does not start with it cannot serve
  the implicit tenant predicate
- **Email unique *per tenant*, not globally** — two companies may legitimately share an address
- **Soft deletes** — a hard delete destroys the audit trail's referent
- **`ddl-auto: validate`** — entity/schema drift becomes a startup failure

### Testing

| Suite | Count | Proves |
|---|---|---|
| `TenantIsolationTest` | 11 | Reads, writes, deletes, aggregates, **native SQL**, and pooled connections are all isolated; missing context returns **nothing** |
| `RefreshTokenRotationTest` | 11 | Rotation, hashed storage, family revocation on reuse, family independence, enumeration resistance |
| `RoleHierarchyTest` | 14 | Privilege implication — pure unit, no Spring |
| `ApiEndToEndTest` | 14 | Full HTTP stack: forged tokens, RBAC per role, cross-tenant attacks, audit trail |

The isolation tests are written as **attacks**, not as feature checks:

- fetch another tenant's row **by its exact primary key** (the IDOR case — no listing endpoint, no
  application filter involved)
- **insert** a row with a foreign `tenant_id` (write-side leak; a read-only suite would miss it)
- delete another tenant's row **with a genuine OWNER token** (RBAC would allow it; only isolation
  stops it)
- run **raw SQL with no `WHERE` clause** (a Hibernate filter would not touch this)
- borrow a pooled connection under tenant A, then query with **no tenant at all**

And the setup is as important as the assertions: the test container creates the restricted role and
wires two data sources exactly as production does. A test connecting as superuser would exercise a
system with every policy disabled — and would pass.

---

## Project layout

```
src/main/java/com/portfolio/saas/
├── tenant/     TenantContext (ThreadLocal), TenantFilter (from the verified JWT),
│               TenantAwareDataSource (set_config + RESET on close)
├── security/   SecurityConfiguration — RS256 keys, filter order, method security
├── auth/       AuthService (rotation + reuse detection), TenantScopedAuthOperations, JwtIssuer
├── domain/     AppUser, Project, RefreshToken (family lineage), AuditEntry, FeatureFlag, Role
├── audit/      AuditService — REQUIRES_NEW so failures survive rollback
├── flags/      FeatureFlagService — per-tenant, RLS-protected
├── api/        ProjectService (@PreAuthorize), controllers, ApiExceptionHandler
└── config/     DataSourceConfiguration — migration vs runtime credentials
src/main/resources/db/
├── init/       creates the restricted saas_app role BEFORE migrations
└── migration/  schema, RLS policies, grants
docs/ARCHITECTURE.md
```

---

## Resume bullet

> Built a multi-tenant SaaS backend (Spring Boot 3.5, Java 21, Spring Security, PostgreSQL) enforcing
> tenant isolation through row-level security bound to each connection, so no repository method or
> query carries a tenant predicate and a forgotten `WHERE` clause cannot leak data — verified by a
> test suite that attacks the boundary directly (cross-tenant reads by primary key, forged-tenant
> inserts, raw SQL, and pooled-connection reuse) and asserts that a missing tenant context returns
> zero rows rather than all rows. Implemented OAuth2 JWT authentication with refresh token rotation
> and reuse detection that revokes an entire token family on replay, plus a role hierarchy, an
> append-only audit trail written in a separate transaction so denied operations still appear in the
> security log, and per-tenant feature flags.

## Interview questions this project prepares you for

- Compare database-per-tenant, schema-per-tenant, and shared-schema. When does each win?
- What is row-level security and why is it stronger than filtering in the application?
- **Why does the application need a different database role from the migrations?**
- What happens if a code path forgets to set the tenant? Why does it fail closed?
- Why are both `USING` and `WITH CHECK` required?
- Why isn't a Hibernate `@Filter` enough?
- Why must the tenant come from the JWT rather than a header?
- Connection pooling and tenant context — where's the leak, and how is it closed?
- Why must the tenant be established *before* the transaction begins?
- Why is rotation alone insufficient? What does reuse detection add?
- Why revoke the whole family instead of the replayed token?
- Why BCrypt for passwords but SHA-256 for refresh tokens?
- Why 404 and not 403 for another tenant's resource?
- Why does the audit write use `REQUIRES_NEW`?

package com.portfolio.saas.auth;

import com.portfolio.saas.domain.AppUser;
import com.portfolio.saas.domain.AppUserRepository;
import com.portfolio.saas.domain.RefreshToken;
import com.portfolio.saas.domain.RefreshTokenRepository;
import com.portfolio.saas.domain.Tenant;
import com.portfolio.saas.domain.TenantRepository;
import java.time.Instant;
import java.util.Optional;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The transactional half of authentication, deliberately split into its own bean.
 *
 * <p><b>Why the split exists — a subtle and expensive bug.</b> Hibernate acquires its JDBC
 * connection <em>lazily</em>, on the first statement of a transaction, and then reuses that same
 * connection for the rest of it. {@code TenantAwareDataSource} binds the tenant at connection
 * acquisition. Put together, that means:
 *
 * <pre>
 *   &#64;Transactional
 *   public TokenPair login(String tenantId, ...) {
 *       tenants.findById(tenantId);              // ← connection acquired HERE, with NO tenant
 *       return TenantContext.callAs(tenantId, () -&gt;
 *           users.findByEmail(email));           // ← too late: same connection, still no tenant
 *   }
 * </pre>
 *
 * <p>Every RLS policy then matches nothing, the user lookup returns empty, and login fails with
 * "Invalid credentials" for a perfectly valid password. The failure is maddening precisely because
 * the code <em>looks</em> correct — the tenant context is set, just one statement too late.
 *
 * <p><b>The rule this encodes: the tenant must be established BEFORE the transaction that needs it
 * begins.</b> Keeping these methods in a separate bean forces the call to cross the Spring proxy
 * boundary, so the caller can wrap the whole transaction in {@code TenantContext.callAs(...)}. A
 * self-invocation would not start a new transaction at all and would silently reuse the wrong
 * connection.
 */
@Service
public class TenantScopedAuthOperations {

    private final AppUserRepository users;
    private final RefreshTokenRepository refreshTokens;
    private final TenantRepository tenants;

    public TenantScopedAuthOperations(AppUserRepository users,
                                      RefreshTokenRepository refreshTokens,
                                      TenantRepository tenants) {
        this.users = users;
        this.refreshTokens = refreshTokens;
        this.tenants = tenants;
    }

    /**
     * Resolves a tenant. Safe to call with no tenant context because the {@code tenant} table is
     * intentionally excluded from RLS — login must identify a tenant before one can be established.
     */
    @Transactional(readOnly = true)
    public Optional<Tenant> findActiveTenant(String tenantId) {
        return tenants.findById(tenantId).filter(Tenant::isActive);
    }

    /** Must be invoked inside {@code TenantContext.callAs(...)}. */
    @Transactional(readOnly = true)
    public Optional<AppUser> findUserByEmail(String email) {
        return users.findByEmail(email.toLowerCase().trim());
    }

    @Transactional(readOnly = true)
    public Optional<AppUser> findActiveUser(String userId) {
        return users.findById(userId).filter(AppUser::isActive);
    }

    @Transactional(readOnly = true)
    public Optional<RefreshToken> findByHash(String tokenHash) {
        return refreshTokens.findByTokenHash(tokenHash);
    }

    @Transactional
    public RefreshToken save(RefreshToken token) {
        return refreshTokens.save(token);
    }

    /** Consumes a token and stores the replacement in one transaction. */
    @Transactional
    public void consumeAndReplace(String tokenId, RefreshToken replacement) {
        refreshTokens.findById(tokenId).ifPresent(RefreshToken::markUsed);
        refreshTokens.save(replacement);
    }

    @Transactional
    public int revokeFamily(String familyId, Instant now, String reason) {
        return refreshTokens.revokeFamily(familyId, now, reason);
    }
}

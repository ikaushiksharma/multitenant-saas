package com.portfolio.saas.auth;

import com.portfolio.saas.audit.AuditService;
import com.portfolio.saas.domain.AppUser;
import com.portfolio.saas.domain.RefreshToken;
import com.portfolio.saas.tenant.TenantContext;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Authentication: login, refresh with rotation, and logout.
 *
 * <p><b>Refresh token rotation with reuse detection.</b> Rotation alone is only a partial control:
 *
 * <pre>
 *   Attacker steals refresh token R1 (XSS, malware, a leaked log line).
 *   Now BOTH parties hold a valid R1.
 *
 *   Without rotation:      both refresh forever. The theft is never detectable.
 *   With rotation only:    whoever refreshes first gets R2; the other is simply rejected.
 *                          The victim is logged out, the ATTACKER KEEPS A LIVE SESSION,
 *                          and nobody learns a theft occurred.
 *   With reuse detection:  a SECOND use of R1 proves the token was duplicated. Revoke the entire
 *                          family, ending the attacker's session AND the victim's, forcing a
 *                          fresh authentication.
 * </pre>
 *
 * <p>The replay is the signal, and it cannot occur in normal operation: a real client discards a
 * refresh token the instant it exchanges it.
 *
 * <p><b>This class is intentionally NOT {@code @Transactional}.</b> The tenant must be established
 * before any transaction begins — see {@link TenantScopedAuthOperations} for why one statement in
 * the wrong order silently disables every RLS policy for the whole transaction.
 */
@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private static final Duration REFRESH_TTL = Duration.ofDays(30);
    private static final int TOKEN_BYTES = 32;   // 256 bits of entropy

    /** Separates the tenant prefix from the random part of a refresh token. */
    private static final char TENANT_SEPARATOR = '.';

    private final TenantScopedAuthOperations operations;
    private final PasswordEncoder passwordEncoder;
    private final JwtIssuer jwtIssuer;
    private final AuditService audit;
    private final Clock clock;

    /**
     * {@link SecureRandom}, never {@link java.util.Random}. {@code Random} is a linear congruential
     * generator: a couple of observed outputs let an attacker predict every subsequent one, which
     * would make refresh tokens forgeable.
     */
    private final SecureRandom secureRandom = new SecureRandom();

    public AuthService(TenantScopedAuthOperations operations,
                       PasswordEncoder passwordEncoder,
                       JwtIssuer jwtIssuer,
                       AuditService audit,
                       Clock clock) {
        this.operations = operations;
        this.passwordEncoder = passwordEncoder;
        this.jwtIssuer = jwtIssuer;
        this.audit = audit;
        this.clock = clock;
    }

    /**
     * Authenticates a user within a tenant.
     *
     * <p>The tenant is supplied explicitly (subdomain, header, or request field) because the same
     * email may legitimately exist in several tenants. Resolving "which tenant owns this address?"
     * globally would leak which customers a person belongs to.
     */
    public TokenPair login(String tenantId, String email, String rawPassword, String ipAddress) {
        var tenant = operations.findActiveTenant(tenantId)
                .orElseThrow(() -> new AuthenticationFailedException("Invalid credentials"));

        // Tenant context established BEFORE any tenant-scoped transaction starts.
        return TenantContext.callAs(tenant.getId(), () -> {
            var user = operations.findUserByEmail(email).orElse(null);

            // Uniform failure for "no such user" and "wrong password". Distinguishing them turns
            // login into an account-enumeration oracle, telling an attacker which addresses are
            // registered — valuable for phishing and credential stuffing.
            if (user == null || !user.isActive()
                    || !passwordEncoder.matches(rawPassword, user.getPasswordHash())) {

                // Failures are audited precisely because a run of them is the clearest signal that
                // an attack is under way. A log of successes only is the log an attacker prefers.
                audit.record(tenantId, user == null ? null : user.getId(), "LOGIN", "SESSION",
                        null, "DENIED", "Invalid credentials for " + email, ipAddress);
                throw new AuthenticationFailedException("Invalid credentials");
            }

            // A fresh family per login: each device is its own revocable lineage, so compromising
            // one session does not sign the user out everywhere.
            String familyId = UUID.randomUUID().toString();
            var pair = issueTokens(user, familyId);

            audit.record(tenantId, user.getId(), "LOGIN", "SESSION", familyId, "SUCCESS",
                    null, ipAddress);
            return pair;
        });
    }

    /**
     * Exchanges a refresh token for a new pair, rotating it.
     *
     * @throws TokenReuseException if the token was already used — the whole family is revoked
     */
    public TokenPair refresh(String rawRefreshToken, String ipAddress) {
        // The tenant is carried IN the token, as a prefix. It has to be: refresh_token is under RLS,
        // so looking a token up requires a tenant context, but the caller has not authenticated yet
        // and therefore has no verified tenant. Encoding it in the token makes it self-describing.
        // This is safe — a tenant id is not a secret, and the 256 bits of entropy after the prefix
        // are what actually authenticate the request.
        String tenantId = extractTenantId(rawRefreshToken);
        String hash = hash(rawRefreshToken);
        Instant now = clock.instant();

        return TenantContext.callAs(tenantId, () -> {
            var token = operations.findByHash(hash)
                    .orElseThrow(() -> new AuthenticationFailedException("Invalid refresh token"));

            // ---- REUSE DETECTION ----
            if (token.isUsed()) {
                int revoked = operations.revokeFamily(token.getFamilyId(), now,
                        "Reuse detected: token replayed after rotation");

                log.warn("SECURITY: refresh token reuse detected for user {} in tenant {}; "
                                + "revoked {} tokens in family {}",
                        token.getUserId(), token.getTenantId(), revoked, token.getFamilyId());

                audit.record(token.getTenantId(), token.getUserId(), "TOKEN_REUSE_DETECTED",
                        "SESSION", token.getFamilyId(), "DENIED",
                        "Revoked " + revoked + " tokens in family", ipAddress);

                throw new TokenReuseException();
            }

            if (!token.isUsable(now)) {
                audit.record(token.getTenantId(), token.getUserId(), "REFRESH", "SESSION",
                        token.getFamilyId(), "DENIED", "Token expired or revoked", ipAddress);
                throw new AuthenticationFailedException("Refresh token is no longer valid");
            }

            var user = operations.findActiveUser(token.getUserId())
                    .orElseThrow(() -> new AuthenticationFailedException("User is no longer active"));

            // Consume the old token and persist the replacement in ONE transaction. Issuing first
            // and marking used afterwards would leave a window in which the same token could be
            // exchanged twice legitimately, which would defeat reuse detection entirely.
            String accessToken = jwtIssuer.issue(user);
            var replacement = buildRefreshToken(user, token.getFamilyId());
            operations.consumeAndReplace(token.getId(), replacement.entity());

            audit.record(token.getTenantId(), user.getId(), "REFRESH", "SESSION",
                    token.getFamilyId(), "SUCCESS", null, ipAddress);

            return new TokenPair(accessToken, replacement.rawToken(),
                    jwtIssuer.accessTokenTtl().toSeconds());
        });
    }

    /** Revokes the family behind a refresh token — a real logout, not a client-side discard. */
    public void logout(String rawRefreshToken, String ipAddress) {
        String tenantId = extractTenantId(rawRefreshToken);
        String hash = hash(rawRefreshToken);

        TenantContext.callAs(tenantId, () -> {
            operations.findByHash(hash).ifPresent(token -> {
                int revoked = operations.revokeFamily(token.getFamilyId(), clock.instant(), "User logout");
                audit.record(token.getTenantId(), token.getUserId(), "LOGOUT", "SESSION",
                        token.getFamilyId(), "SUCCESS", "Revoked " + revoked + " tokens", ipAddress);
            });
            return null;
        });
    }

    private TokenPair issueTokens(AppUser user, String familyId) {
        String accessToken = jwtIssuer.issue(user);
        var refresh = buildRefreshToken(user, familyId);
        operations.save(refresh.entity());
        return new TokenPair(accessToken, refresh.rawToken(), jwtIssuer.accessTokenTtl().toSeconds());
    }

    private IssuedRefreshToken buildRefreshToken(AppUser user, String familyId) {
        byte[] random = new byte[TOKEN_BYTES];
        secureRandom.nextBytes(random);
        String rawToken = user.getTenantId() + TENANT_SEPARATOR
                + Base64.getUrlEncoder().withoutPadding().encodeToString(random);

        var entity = RefreshToken.issue(
                UUID.randomUUID().toString(),
                user.getTenantId(),
                user.getId(),
                hash(rawToken),
                familyId,
                clock.instant().plus(REFRESH_TTL));

        return new IssuedRefreshToken(rawToken, entity);
    }

    private static String extractTenantId(String rawRefreshToken) {
        if (rawRefreshToken == null) {
            throw new AuthenticationFailedException("Invalid refresh token");
        }
        int separator = rawRefreshToken.indexOf(TENANT_SEPARATOR);
        if (separator <= 0 || separator == rawRefreshToken.length() - 1) {
            // Malformed tokens fail exactly like unknown ones: no extra information for an attacker
            // probing the format.
            throw new AuthenticationFailedException("Invalid refresh token");
        }
        return rawRefreshToken.substring(0, separator);
    }

    /**
     * SHA-256, not BCrypt — and the difference is deliberate.
     *
     * <p>BCrypt is slow <em>by design</em> to resist brute force against low-entropy human
     * passwords. A refresh token is 256 bits of {@link SecureRandom} output, so brute-forcing it is
     * already infeasible; the slow hash would buy nothing while adding real latency to every
     * refresh. Matching the hash to the entropy of the input is the point.
     */
    private static String hash(String token) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(
                    digest.digest(token.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private record IssuedRefreshToken(String rawToken, RefreshToken entity) {
    }

    /** @param expiresIn access token lifetime in seconds */
    public record TokenPair(String accessToken, String refreshToken, long expiresIn) {
    }
}

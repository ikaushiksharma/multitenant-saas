package com.portfolio.saas.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * A refresh token, stored hashed, participating in a rotation family.
 *
 * <p><b>Why store a hash.</b> A refresh token is a long-lived bearer credential — often more
 * valuable than the password, because it silently mints access tokens. A database leak of plaintext
 * refresh tokens is a full account takeover for every user. Hashing means the leaked rows are
 * useless.
 *
 * <p><b>Why a family id.</b> Rotation alone is not enough. If a token is stolen, both the attacker
 * and the legitimate user hold a valid token, and whoever refreshes second presents an
 * already-consumed one. The family links every token descended from a single login, so detecting
 * that replay lets us revoke the <em>entire lineage</em> — logging out the attacker and the victim,
 * and forcing a fresh authentication. Without the family we could only reject the one replayed
 * token, leaving the attacker's other tokens live.
 */
@Entity
@Table(name = "refresh_token")
public class RefreshToken {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 64)
    private String id;

    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId;

    @Column(name = "user_id", nullable = false, length = 64)
    private String userId;

    @Column(name = "token_hash", nullable = false, length = 128)
    private String tokenHash;

    /** Shared by every token descended from one login. Revocation operates on this. */
    @Column(name = "family_id", nullable = false, length = 64)
    private String familyId;

    @Column(name = "issued_at", nullable = false)
    private Instant issuedAt = Instant.now();

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    /** Set the first time this token is exchanged. A second exchange means replay. */
    @Column(name = "used_at")
    private Instant usedAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Column(name = "revoke_reason", length = 255)
    private String revokeReason;

    protected RefreshToken() {
    }

    public static RefreshToken issue(String id, String tenantId, String userId,
                                     String tokenHash, String familyId, Instant expiresAt) {
        var token = new RefreshToken();
        token.id = id;
        token.tenantId = tenantId;
        token.userId = userId;
        token.tokenHash = tokenHash;
        token.familyId = familyId;
        token.issuedAt = Instant.now();
        token.expiresAt = expiresAt;
        return token;
    }

    public void markUsed() {
        this.usedAt = Instant.now();
    }

    public void revoke(String reason) {
        if (this.revokedAt == null) {
            this.revokedAt = Instant.now();
            this.revokeReason = reason;
        }
    }

    public boolean isUsed() {
        return usedAt != null;
    }

    public boolean isRevoked() {
        return revokedAt != null;
    }

    public boolean isExpired(Instant now) {
        return expiresAt.isBefore(now);
    }

    /** A token is usable only if it is unused, unrevoked, and unexpired. */
    public boolean isUsable(Instant now) {
        return !isUsed() && !isRevoked() && !isExpired(now);
    }

    public String getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getUserId() {
        return userId;
    }

    public String getFamilyId() {
        return familyId;
    }

    public String getTokenHash() {
        return tokenHash;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public Instant getUsedAt() {
        return usedAt;
    }

    public String getRevokeReason() {
        return revokeReason;
    }
}

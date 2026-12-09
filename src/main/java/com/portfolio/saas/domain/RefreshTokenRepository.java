package com.portfolio.saas.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, String> {

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    List<RefreshToken> findByFamilyId(String familyId);

    /**
     * Revokes an entire rotation family in one statement.
     *
     * <p>A bulk update rather than load-modify-save: this runs during an active token theft, so it
     * must be fast and atomic. Loading the family into the persistence context to flip a flag on
     * each row would be slower and would leave a window in which the attacker's token is still live.
     */
    @Modifying
    @Query("""
           update RefreshToken t
              set t.revokedAt = :now, t.revokeReason = :reason
            where t.familyId = :familyId and t.revokedAt is null
           """)
    int revokeFamily(@Param("familyId") String familyId,
                     @Param("now") Instant now,
                     @Param("reason") String reason);

    @Modifying
    @Query("delete from RefreshToken t where t.expiresAt < :cutoff")
    int deleteExpiredBefore(@Param("cutoff") Instant cutoff);
}

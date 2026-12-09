package com.portfolio.saas.auth;

import com.nimbusds.jose.jwk.RSAKey;
import com.portfolio.saas.domain.AppUser;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Component;

/**
 * Issues signed access tokens.
 *
 * <p><b>Why the access token is short-lived (15 minutes).</b> A JWT is verified by signature alone,
 * so it cannot be revoked — once issued, it is valid until it expires, no matter what happens to the
 * user's account. Short expiry bounds that window. The long-lived credential is the refresh token,
 * which lives in the database and therefore <em>can</em> be revoked instantly.
 *
 * <p>That split is the whole design: statelessness where it buys scale (request authorisation), and
 * server-side state where it buys control (session revocation).
 *
 * <p><b>The tenant claim is authoritative.</b> {@code TenantFilter} takes the tenant from the signed
 * token, never from a request header. A tenant id supplied by the client would be trivially forged
 * and would defeat every isolation control below it.
 */
@Component
public class JwtIssuer {

    private final JwtEncoder encoder;
    private final Clock clock;
    private final Duration accessTokenTtl;
    private final String issuer;
    private final String keyId;

    public JwtIssuer(JwtEncoder encoder,
                     RSAKey rsaKey,
                     Clock clock,
                     @Value("${saas.jwt.issuer:multitenant-saas}") String issuer,
                     @Value("${saas.jwt.access-token-ttl:PT15M}") Duration accessTokenTtl) {
        this.encoder = encoder;
        this.clock = clock;
        this.issuer = issuer;
        this.accessTokenTtl = accessTokenTtl;
        this.keyId = rsaKey.getKeyID();
    }

    public String issue(AppUser user) {
        Instant now = clock.instant();

        var claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .issuedAt(now)
                .expiresAt(now.plus(accessTokenTtl))
                .subject(user.getId())
                // Custom claims. `tid` is load-bearing: it is the only trusted source of the
                // caller's tenant, and the entire RLS chain hangs off it.
                .claim("tid", user.getTenantId())
                .claim("email", user.getEmail())
                .claim("role", user.getRole().name())
                // Authorities are expanded from the role hierarchy at issue time, so authorisation
                // checks on the request path stay simple string comparisons.
                .claim("authorities", user.getRole().authorities())
                .build();

        var header = JwsHeader.with(org.springframework.security.oauth2.jose.jws.SignatureAlgorithm.RS256)
                .keyId(keyId)
                .build();

        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    public Duration accessTokenTtl() {
        return accessTokenTtl;
    }
}

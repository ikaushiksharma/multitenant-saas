package com.portfolio.saas.security;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.portfolio.saas.tenant.TenantFilter;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.UUID;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;

/**
 * Security wiring.
 *
 * <p>{@code @EnableMethodSecurity} turns on {@code @PreAuthorize}. Authorisation is expressed at the
 * service layer rather than only in URL matchers, because URL rules protect endpoints while method
 * rules protect <em>behaviour</em> — the same service method is reachable from a controller, a
 * scheduled job, and a message listener, and only method security covers all three.
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfiguration {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        var tenantFilter = new TenantFilter();

        http
                // CSRF is disabled because this is a stateless token API with no cookies. CSRF
                // exploits the browser's automatic credential attachment; a bearer token in an
                // Authorization header is never sent automatically, so there is nothing to forge.
                // (This reasoning would NOT hold if tokens were stored in cookies.)
                .csrf(csrf -> csrf.disable())

                // No server-side session at all. Every request carries its own proof of identity,
                // so any instance can serve any request and horizontal scaling needs no sticky
                // sessions or shared session store.
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.POST, "/api/auth/**").permitAll()
                        .requestMatchers("/actuator/health/**", "/actuator/info").permitAll()
                        // Deny by default. An endpoint added tomorrow is protected automatically
                        // rather than being accidentally public until someone notices.
                        .anyRequest().authenticated())

                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthenticationConverter())))

                .httpBasic(Customizer.withDefaults());

        // Tenant resolution runs immediately AFTER the bearer token has been validated: the tenant
        // is read from the verified JWT, never from a client-supplied header. Ordering it before
        // authentication would mean trusting an unverified claim, defeating every isolation control
        // downstream.
        //
        // The anchor must be BearerTokenAuthenticationFilter, not UsernamePasswordAuthenticationFilter.
        // The latter sits EARLIER in the chain, so anchoring there places this filter before the JWT
        // has been validated: the SecurityContext is still empty, no tenant is set, and every
        // tenant-scoped request fails with TenantContextMissingException. The filter looks correctly
        // wired and silently never sees an authenticated request.
        http.addFilterAfter(tenantFilter, BearerTokenAuthenticationFilter.class);

        return http.build();
    }

    private JwtAuthenticationConverter jwtAuthenticationConverter() {
        var authorities = new JwtGrantedAuthoritiesConverter();
        authorities.setAuthoritiesClaimName("authorities");
        // Empty prefix: the role hierarchy was already expanded into "ROLE_" values at issue time,
        // so adding Spring's default "SCOPE_" prefix here would produce "SCOPE_ROLE_ADMIN".
        authorities.setAuthorityPrefix("");

        var converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(authorities);
        return converter;
    }

    /**
     * RSA key pair for signing.
     *
     * <p>Generated at startup for this demo, which means tokens do not survive a restart. In
     * production the key would come from a KMS or a mounted secret, and would be rotated with a
     * published JWKS so old tokens stay verifiable during the overlap.
     *
     * <p>RS256 rather than HS256 deliberately: with an asymmetric key, other services can verify
     * tokens using only the public key, so a compromised verifier cannot mint tokens. HS256 requires
     * sharing the signing secret with every verifier.
     */
    @Bean
    public RSAKey rsaKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair pair = generator.generateKeyPair();
            return new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                    .privateKey((RSAPrivateKey) pair.getPrivate())
                    .keyID(UUID.randomUUID().toString())
                    .build();
        } catch (Exception e) {
            throw new IllegalStateException("Unable to generate RSA key pair", e);
        }
    }

    @Bean
    public JwtEncoder jwtEncoder(RSAKey rsaKey) {
        JWKSource<SecurityContext> jwks = new ImmutableJWKSet<>(new JWKSet(rsaKey));
        return new NimbusJwtEncoder(jwks);
    }

    @Bean
    public JwtDecoder jwtDecoder(RSAKey rsaKey) throws Exception {
        return NimbusJwtDecoder.withPublicKey(rsaKey.toRSAPublicKey()).build();
    }

    /**
     * BCrypt with strength 12.
     *
     * <p>Higher than the default 10 because the default was chosen years ago against slower
     * hardware. Each increment doubles the work; 12 keeps a single hash in the tens of milliseconds
     * on modern CPUs — negligible for a login, meaningfully expensive for an offline attacker
     * grinding a leaked table.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    @Bean
    public java.time.Clock clock() {
        return java.time.Clock.systemUTC();
    }
}

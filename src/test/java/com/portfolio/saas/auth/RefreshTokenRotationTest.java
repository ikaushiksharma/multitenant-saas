package com.portfolio.saas.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.portfolio.saas.domain.AppUser;
import com.portfolio.saas.domain.AppUserRepository;
import com.portfolio.saas.domain.RefreshToken;
import com.portfolio.saas.domain.RefreshTokenRepository;
import com.portfolio.saas.domain.Role;
import com.portfolio.saas.domain.Tenant;
import com.portfolio.saas.domain.TenantRepository;
import com.portfolio.saas.isolation.SaasTestBase;
import com.portfolio.saas.tenant.TenantContext;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Refresh token rotation and reuse detection.
 *
 * <p>The reuse test is the one that matters. Rotation on its own is a partial control: it stops a
 * stolen token being used forever, but it neither detects the theft nor evicts the attacker. Reuse
 * detection turns the replay into evidence and revokes the whole lineage.
 */
@SpringBootTest
class RefreshTokenRotationTest extends SaasTestBase {

    private static final String TENANT = "tenant-auth";
    private static final String EMAIL = "user@example.com";
    private static final String PASSWORD = "correct-horse-battery-staple";

    @Autowired
    private AuthService authService;

    @Autowired
    private AppUserRepository users;

    @Autowired
    private TenantRepository tenants;

    @Autowired
    private RefreshTokenRepository refreshTokens;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private TransactionTemplate tx;

    @BeforeEach
    void seed() {
        tenants.save(Tenant.create(TENANT, "Auth Tenant", "PRO"));
        TenantContext.callAs(TENANT, () -> tx.execute(s -> {
            refreshTokens.deleteAllInBatch();
            users.deleteAllInBatch();
            users.save(AppUser.create(UUID.randomUUID().toString(), TENANT, EMAIL,
                    passwordEncoder.encode(PASSWORD), Role.ADMIN));
            return null;
        }));
    }

    @Test
    @DisplayName("login returns an access token and a refresh token")
    void loginIssuesTokenPair() {
        var pair = authService.login(TENANT, EMAIL, PASSWORD, "10.0.0.1");

        assertThat(pair.accessToken()).isNotBlank();
        assertThat(pair.refreshToken()).isNotBlank();
        assertThat(pair.expiresIn()).isEqualTo(900);   // 15 minutes
    }

    @Test
    @DisplayName("the refresh token is stored HASHED, never in plaintext")
    void refreshTokenIsStoredHashed() {
        var pair = authService.login(TENANT, EMAIL, PASSWORD, "10.0.0.1");

        var stored = TenantContext.callAs(TENANT, () -> tx.execute(s -> refreshTokens.findAll()));

        assertThat(stored).hasSize(1);
        assertThat(stored.getFirst().getTokenHash())
                .as("a database leak must not hand over usable long-lived credentials")
                .isNotEqualTo(pair.refreshToken())
                .hasSize(64);   // SHA-256 hex
    }

    @Test
    @DisplayName("refreshing rotates: a NEW refresh token is issued and the old one is consumed")
    void refreshRotatesTheToken() {
        var first = authService.login(TENANT, EMAIL, PASSWORD, "10.0.0.1");
        var second = authService.refresh(first.refreshToken(), "10.0.0.1");

        assertThat(second.refreshToken())
                .as("a fresh token each time bounds the value of any single stolen one")
                .isNotEqualTo(first.refreshToken());
        assertThat(second.accessToken()).isNotBlank();
    }

    @Test
    @DisplayName("rotation keeps the same family, so one login is one revocable lineage")
    void rotationPreservesTheFamily() {
        var first = authService.login(TENANT, EMAIL, PASSWORD, "10.0.0.1");
        authService.refresh(first.refreshToken(), "10.0.0.1");

        var all = TenantContext.callAs(TENANT, () -> tx.execute(s -> refreshTokens.findAll()));

        assertThat(all).hasSize(2);
        assertThat(all.stream().map(RefreshToken::getFamilyId).distinct())
                .as("both tokens descend from the same login")
                .hasSize(1);
    }

    @Test
    @DisplayName("THE security test: reusing a rotated token revokes the ENTIRE family")
    void tokenReuseRevokesTheWholeFamily() {
        // Attacker and victim both hold R1.
        var stolen = authService.login(TENANT, EMAIL, PASSWORD, "10.0.0.1");

        // The victim refreshes first and receives R2. R1 is now consumed.
        var legitimate = authService.refresh(stolen.refreshToken(), "10.0.0.1");

        // The attacker replays R1. This cannot happen in normal operation — a real client discards
        // a token the instant it exchanges it — so it is proof of duplication.
        assertThatThrownBy(() -> authService.refresh(stolen.refreshToken(), "10.0.0.66"))
                .isInstanceOf(TokenReuseException.class);

        // The victim's still-valid R2 must ALSO be dead. Revoking only the replayed token would
        // leave the attacker's other tokens live and nobody any the wiser.
        assertThatThrownBy(() -> authService.refresh(legitimate.refreshToken(), "10.0.0.1"))
                .as("the entire lineage is revoked; both parties must re-authenticate")
                .isInstanceOf(AuthenticationFailedException.class);

        var all = TenantContext.callAs(TENANT, () -> tx.execute(s -> refreshTokens.findAll()));
        assertThat(all)
                .as("every token in the family carries a revocation reason")
                .allSatisfy(t -> assertThat(t.isRevoked()).isTrue());
    }

    @Test
    @DisplayName("revoking one family does not log the user out of their other devices")
    void familiesAreIndependent() {
        var laptop = authService.login(TENANT, EMAIL, PASSWORD, "10.0.0.1");
        var phone = authService.login(TENANT, EMAIL, PASSWORD, "10.0.0.2");

        // Compromise the laptop session only.
        authService.refresh(laptop.refreshToken(), "10.0.0.1");
        assertThatThrownBy(() -> authService.refresh(laptop.refreshToken(), "10.0.0.66"))
                .isInstanceOf(TokenReuseException.class);

        // The phone is a separate family and must be unaffected. Sharing one family across logins
        // would mean any single compromise signs the user out everywhere.
        assertThat(authService.refresh(phone.refreshToken(), "10.0.0.2").accessToken()).isNotBlank();
    }

    @Test
    @DisplayName("logout revokes the family — a real logout, not a client-side discard")
    void logoutRevokesFamily() {
        var pair = authService.login(TENANT, EMAIL, PASSWORD, "10.0.0.1");

        authService.logout(pair.refreshToken(), "10.0.0.1");

        assertThatThrownBy(() -> authService.refresh(pair.refreshToken(), "10.0.0.1"))
                .isInstanceOf(AuthenticationFailedException.class);
    }

    @Test
    @DisplayName("a wrong password and an unknown user fail identically")
    void failuresAreIndistinguishable() {
        // Different messages would turn login into an account-enumeration oracle.
        var wrongPassword = org.assertj.core.api.Assertions.catchThrowable(
                () -> authService.login(TENANT, EMAIL, "wrong", "10.0.0.1"));
        var unknownUser = org.assertj.core.api.Assertions.catchThrowable(
                () -> authService.login(TENANT, "nobody@example.com", PASSWORD, "10.0.0.1"));

        assertThat(wrongPassword).isInstanceOf(AuthenticationFailedException.class);
        assertThat(unknownUser).isInstanceOf(AuthenticationFailedException.class);
        assertThat(wrongPassword.getMessage())
                .as("an attacker must not learn which addresses are registered")
                .isEqualTo(unknownUser.getMessage());
    }

    @Test
    @DisplayName("a garbage refresh token is rejected without revealing anything")
    void unknownRefreshTokenIsRejected() {
        assertThatThrownBy(() -> authService.refresh("not-a-real-token", "10.0.0.1"))
                .isInstanceOf(AuthenticationFailedException.class);
    }

    @Test
    @DisplayName("a user in another tenant cannot log in through this tenant")
    void loginIsTenantScoped() {
        tenants.save(Tenant.create("other-tenant", "Other", "FREE"));

        assertThatThrownBy(() -> authService.login("other-tenant", EMAIL, PASSWORD, "10.0.0.1"))
                .as("the same email in a different tenant is a different account entirely")
                .isInstanceOf(AuthenticationFailedException.class);
    }

    @Test
    @DisplayName("refresh tokens are unpredictable (SecureRandom, not Random)")
    void refreshTokensAreUnpredictable() {
        var tokens = new java.util.HashSet<String>();
        for (int i = 0; i < 20; i++) {
            tokens.add(authService.login(TENANT, EMAIL, PASSWORD, "10.0.0.1").refreshToken());
        }

        assertThat(tokens).as("no collisions across 20 issued tokens").hasSize(20);
        assertThat(tokens.iterator().next().length())
                .as("256 bits base64url-encoded")
                .isGreaterThanOrEqualTo(43);
    }
}

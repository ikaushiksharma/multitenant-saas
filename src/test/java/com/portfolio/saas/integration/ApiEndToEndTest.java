package com.portfolio.saas.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.portfolio.saas.auth.AuthService;
import com.portfolio.saas.domain.AppUser;
import com.portfolio.saas.domain.AppUserRepository;
import com.portfolio.saas.domain.ProjectRepository;
import com.portfolio.saas.domain.RefreshTokenRepository;
import com.portfolio.saas.domain.Role;
import com.portfolio.saas.domain.Tenant;
import com.portfolio.saas.domain.TenantRepository;
import com.portfolio.saas.isolation.SaasTestBase;
import com.portfolio.saas.tenant.TenantContext;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Full HTTP stack: JWT authentication, RBAC enforcement, tenant isolation, and auditing, exercised
 * through the real API.
 *
 * <p>The isolation tests in this suite are the ones that matter most — they attack the API the way a
 * malicious customer actually would: with a perfectly valid token for their own tenant, asking for
 * another tenant's resource by id.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ApiEndToEndTest extends SaasTestBase {

    private static final String TENANT_A = "acme";
    private static final String TENANT_B = "globex";
    private static final String PASSWORD = "correct-horse-battery-staple";

    @Autowired
    private TestRestTemplate rest;

    @Autowired
    private AuthService authService;

    @Autowired
    private TenantRepository tenants;

    @Autowired
    private AppUserRepository users;

    @Autowired
    private ProjectRepository projects;

    @Autowired
    private RefreshTokenRepository refreshTokens;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private TransactionTemplate tx;

    @LocalServerPort
    private int port;

    @BeforeEach
    void seed() {
        tenants.save(Tenant.create(TENANT_A, "Acme Corp", "PRO"));
        tenants.save(Tenant.create(TENANT_B, "Globex", "FREE"));

        for (String tenantId : List.of(TENANT_A, TENANT_B)) {
            TenantContext.callAs(tenantId, () -> tx.execute(s -> {
                refreshTokens.deleteAllInBatch();
                projects.deleteAllInBatch();
                users.deleteAllInBatch();
                for (Role role : Role.values()) {
                    users.save(AppUser.create(UUID.randomUUID().toString(), tenantId,
                            role.name().toLowerCase() + "@" + tenantId + ".com",
                            passwordEncoder.encode(PASSWORD), role));
                }
                return null;
            }));
        }
    }

    private String url(String path) {
        return "http://localhost:" + port + path;
    }

    private String tokenFor(String tenantId, Role role) {
        return authService.login(tenantId, role.name().toLowerCase() + "@" + tenantId + ".com",
                PASSWORD, "10.0.0.1").accessToken();
    }

    private HttpEntity<String> authed(String token, String body) {
        var headers = new HttpHeaders();
        headers.setBearerAuth(token);
        headers.setContentType(MediaType.APPLICATION_JSON);
        return new HttpEntity<>(body, headers);
    }

    @SuppressWarnings("unchecked")
    private String createProject(String tenantId, Role role, String name) {
        var response = rest.exchange(url("/api/projects"), HttpMethod.POST,
                authed(tokenFor(tenantId, role), "{\"name\":\"" + name + "\"}"), Map.class);
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        return (String) response.getBody().get("id");
    }

    // ---------- authentication ----------

    @Test
    @DisplayName("an unauthenticated request is rejected")
    void anonymousIsRejected() {
        var response = rest.getForEntity(url("/api/projects"), String.class);

        assertThat(response.getStatusCode())
                .as("deny by default — a new endpoint is protected automatically")
                .isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    @DisplayName("a forged token is rejected because the signature does not verify")
    void forgedTokenIsRejected() {
        // Hand-crafted JWT with a plausible payload but no valid RS256 signature.
        String forged = "eyJhbGciOiJub25lIn0."
                + "eyJzdWIiOiJhdHRhY2tlciIsInRpZCI6ImFjbWUiLCJyb2xlIjoiT1dORVIifQ.";

        var response = rest.exchange(url("/api/projects"), HttpMethod.GET,
                authed(forged, null), String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    @DisplayName("a valid token grants access")
    void validTokenIsAccepted() {
        var response = rest.exchange(url("/api/projects"), HttpMethod.GET,
                authed(tokenFor(TENANT_A, Role.VIEWER), null), String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    // ---------- RBAC ----------

    @Test
    @DisplayName("a VIEWER may read but may NOT create")
    void viewerCannotWrite() {
        var read = rest.exchange(url("/api/projects"), HttpMethod.GET,
                authed(tokenFor(TENANT_A, Role.VIEWER), null), String.class);
        assertThat(read.getStatusCode()).isEqualTo(HttpStatus.OK);

        var write = rest.exchange(url("/api/projects"), HttpMethod.POST,
                authed(tokenFor(TENANT_A, Role.VIEWER), "{\"name\":\"nope\"}"), String.class);
        assertThat(write.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    @DisplayName("a MEMBER may create but may NOT delete")
    void memberCannotDelete() {
        String projectId = createProject(TENANT_A, Role.MEMBER, "member-project");

        var delete = rest.exchange(url("/api/projects/" + projectId), HttpMethod.DELETE,
                authed(tokenFor(TENANT_A, Role.MEMBER), null), String.class);

        assertThat(delete.getStatusCode())
                .as("deletion is the most destructive action and is reserved for ADMIN and above")
                .isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    @DisplayName("an ADMIN may delete, exercising the inherited role hierarchy")
    void adminCanDelete() {
        String projectId = createProject(TENANT_A, Role.ADMIN, "admin-project");

        var delete = rest.exchange(url("/api/projects/" + projectId), HttpMethod.DELETE,
                authed(tokenFor(TENANT_A, Role.ADMIN), null), String.class);

        assertThat(delete.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
    }

    @Test
    @DisplayName("only an OWNER may change feature flags")
    void onlyOwnerCanSetFlags() {
        var asAdmin = rest.exchange(url("/api/admin/flags/beta?enabled=true"), HttpMethod.PUT,
                authed(tokenFor(TENANT_A, Role.ADMIN), null), String.class);
        assertThat(asAdmin.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        var asOwner = rest.exchange(url("/api/admin/flags/beta?enabled=true"), HttpMethod.PUT,
                authed(tokenFor(TENANT_A, Role.OWNER), null), String.class);
        assertThat(asOwner.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    // ---------- tenant isolation over HTTP ----------

    @Test
    @DisplayName("ISOLATION: a valid token for tenant B cannot read tenant A's project by id")
    void cannotReadAnotherTenantsProject() {
        String acmeProjectId = createProject(TENANT_A, Role.ADMIN, "acme-secret");

        // A perfectly valid, correctly signed OWNER token — for the wrong tenant. This is exactly
        // how a real cross-tenant IDOR attempt looks.
        var response = rest.exchange(url("/api/projects/" + acmeProjectId), HttpMethod.GET,
                authed(tokenFor(TENANT_B, Role.OWNER), null), String.class);

        assertThat(response.getStatusCode())
                .as("404, not 403 — saying 'forbidden' would confirm the id exists in another tenant")
                .isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    @DisplayName("ISOLATION: listings never include another tenant's projects")
    void listingsAreIsolated() {
        createProject(TENANT_A, Role.ADMIN, "acme-1");
        createProject(TENANT_A, Role.ADMIN, "acme-2");
        createProject(TENANT_B, Role.ADMIN, "globex-1");

        var acme = rest.exchange(url("/api/projects"), HttpMethod.GET,
                authed(tokenFor(TENANT_A, Role.VIEWER), null), List.class);
        var globex = rest.exchange(url("/api/projects"), HttpMethod.GET,
                authed(tokenFor(TENANT_B, Role.VIEWER), null), List.class);

        assertThat(acme.getBody()).hasSize(2);
        assertThat(globex.getBody()).hasSize(1);
    }

    @Test
    @DisplayName("ISOLATION: an admin of tenant B cannot delete tenant A's project")
    void cannotDeleteAnotherTenantsProject() {
        String acmeProjectId = createProject(TENANT_A, Role.ADMIN, "acme-precious");

        // The caller genuinely IS an admin — RBAC alone would allow this. Only isolation stops it,
        // which is precisely why the two controls are not interchangeable.
        var response = rest.exchange(url("/api/projects/" + acmeProjectId), HttpMethod.DELETE,
                authed(tokenFor(TENANT_B, Role.OWNER), null), String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);

        var stillThere = rest.exchange(url("/api/projects/" + acmeProjectId), HttpMethod.GET,
                authed(tokenFor(TENANT_A, Role.VIEWER), null), String.class);
        assertThat(stillThere.getStatusCode())
                .as("the target must be untouched")
                .isEqualTo(HttpStatus.OK);
    }

    @Test
    @DisplayName("ISOLATION: feature flags are per tenant")
    void featureFlagsAreIsolated() {
        rest.exchange(url("/api/admin/flags/beta?enabled=true"), HttpMethod.PUT,
                authed(tokenFor(TENANT_A, Role.OWNER), null), String.class);

        var globexFlags = rest.exchange(url("/api/admin/flags"), HttpMethod.GET,
                authed(tokenFor(TENANT_B, Role.VIEWER), null), Map.class);

        assertThat(globexFlags.getBody())
                .as("one tenant's configuration must not leak the shape of their contract to another")
                .doesNotContainKey("beta");
    }

    // ---------- audit ----------

    @Test
    @DisplayName("mutations are audited, and the audit trail is itself tenant-scoped")
    void mutationsAreAudited() {
        String projectId = createProject(TENANT_A, Role.ADMIN, "audited-project");

        var audit = rest.exchange(url("/api/admin/audit"), HttpMethod.GET,
                authed(tokenFor(TENANT_A, Role.ADMIN), null), List.class);

        assertThat(audit.getStatusCode()).isEqualTo(HttpStatus.OK);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> entries = audit.getBody();
        assertThat(entries).anySatisfy(entry -> {
            assertThat(entry.get("action")).isEqualTo("CREATE");
            assertThat(entry.get("resource")).isEqualTo("PROJECT");
            assertThat(entry.get("resourceId")).isEqualTo(projectId);
        });

        var otherTenantAudit = rest.exchange(url("/api/admin/audit"), HttpMethod.GET,
                authed(tokenFor(TENANT_B, Role.ADMIN), null), List.class);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> otherEntries = otherTenantAudit.getBody();
        assertThat(otherEntries)
                .as("tenant B must not see tenant A's audit trail")
                .noneSatisfy(entry -> assertThat(entry.get("resourceId")).isEqualTo(projectId));
    }

    @Test
    @DisplayName("FAILED logins are audited too — a run of them is how an attack becomes visible")
    void failedLoginsAreAudited() {
        try {
            authService.login(TENANT_A, "admin@" + TENANT_A + ".com", "wrong-password", "10.0.0.66");
        } catch (Exception expected) {
            // intentional
        }

        var audit = rest.exchange(url("/api/admin/audit"), HttpMethod.GET,
                authed(tokenFor(TENANT_A, Role.ADMIN), null), List.class);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> entries = audit.getBody();
        assertThat(entries).anySatisfy(entry -> {
            assertThat(entry.get("action")).isEqualTo("LOGIN");
            assertThat(entry.get("outcome")).isEqualTo("DENIED");
        });
    }

    @Test
    @DisplayName("the full login → use → refresh → use cycle works over HTTP")
    void fullTokenLifecycle() {
        var pair = authService.login(TENANT_A, "admin@" + TENANT_A + ".com", PASSWORD, "10.0.0.1");

        assertThat(rest.exchange(url("/api/projects"), HttpMethod.GET,
                authed(pair.accessToken(), null), String.class).getStatusCode())
                .isEqualTo(HttpStatus.OK);

        var refreshed = authService.refresh(pair.refreshToken(), "10.0.0.1");

        assertThat(rest.exchange(url("/api/projects"), HttpMethod.GET,
                authed(refreshed.accessToken(), null), String.class).getStatusCode())
                .as("the rotated access token works just as well")
                .isEqualTo(HttpStatus.OK);
    }
}

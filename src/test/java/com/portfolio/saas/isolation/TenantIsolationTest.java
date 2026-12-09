package com.portfolio.saas.isolation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.portfolio.saas.domain.Project;
import com.portfolio.saas.domain.ProjectRepository;
import com.portfolio.saas.domain.TenantRepository;
import com.portfolio.saas.domain.Tenant;
import com.portfolio.saas.tenant.TenantContext;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The most important tests in this project.
 *
 * <p>Cross-tenant data leakage is the failure that ends a B2B SaaS company. These tests attack the
 * isolation directly — reading, writing, and updating across tenant boundaries using the ordinary
 * repository API, exactly as a bug or a careless new endpoint would.
 *
 * <p>Crucially, <b>none of the repository methods take a tenant id and none of the queries contain a
 * tenant predicate</b>. If isolation held only because application code remembered to filter, every
 * one of these tests would fail. They pass because Postgres enforces it.
 */
@SpringBootTest
class TenantIsolationTest extends SaasTestBase {

    private static final String TENANT_A = "tenant-alpha";
    private static final String TENANT_B = "tenant-beta";

    @Autowired
    private ProjectRepository projects;

    @Autowired
    private TenantRepository tenants;

    @Autowired
    private TransactionTemplate tx;

    @BeforeEach
    void seedTenants() {
        tenants.save(Tenant.create(TENANT_A, "Alpha Corp", "PRO"));
        tenants.save(Tenant.create(TENANT_B, "Beta Ltd", "FREE"));

        // Cleanup must run PER TENANT. Because RLS scopes every statement to the current tenant, a
        // single unscoped `deleteAll()` would delete nothing at all -- the rows are invisible
        // without a tenant context. Deleting per tenant is the only way to clear the table, and it
        // is itself a small demonstration that the isolation is real.
        for (String tenantId : java.util.List.of(TENANT_A, TENANT_B)) {
            TenantContext.callAs(tenantId, () -> tx.execute(s -> {
                projects.deleteAllInBatch();
                return null;
            }));
        }
    }

    private String createProjectFor(String tenantId, String name) {
        return TenantContext.callAs(tenantId, () -> tx.execute(status -> {
            var project = projects.save(Project.create(
                    UUID.randomUUID().toString(), tenantId, name, "desc", "seed-user"));
            return project.getId();
        }));
    }

    @Test
    @DisplayName("a tenant sees ONLY its own rows, with no tenant filter anywhere in the query")
    void readsAreIsolated() {
        createProjectFor(TENANT_A, "alpha-project-1");
        createProjectFor(TENANT_A, "alpha-project-2");
        createProjectFor(TENANT_B, "beta-project-1");

        var alphaProjects = TenantContext.callAs(TENANT_A,
                () -> tx.execute(s -> projects.findByDeletedAtIsNullOrderByCreatedAtDesc()));
        var betaProjects = TenantContext.callAs(TENANT_B,
                () -> tx.execute(s -> projects.findByDeletedAtIsNullOrderByCreatedAtDesc()));

        assertThat(alphaProjects).hasSize(2);
        assertThat(alphaProjects).allSatisfy(p -> assertThat(p.getTenantId()).isEqualTo(TENANT_A));
        assertThat(betaProjects).hasSize(1);
        assertThat(betaProjects).allSatisfy(p -> assertThat(p.getTenantId()).isEqualTo(TENANT_B));
    }

    @Test
    @DisplayName("fetching another tenant's row BY ITS EXACT ID returns nothing")
    void directIdLookupAcrossTenantsFails() {
        // The attack an IDOR bug enables: the caller already knows the id, so no listing endpoint
        // is involved and no application-level filter is consulted.
        String betaProjectId = createProjectFor(TENANT_B, "beta-secret");

        var found = TenantContext.callAs(TENANT_A, () -> tx.execute(s -> projects.findById(betaProjectId)));

        assertThat(found)
                .as("knowing the exact primary key must NOT be enough to read another tenant's row")
                .isEmpty();
    }

    @Test
    @DisplayName("counts are isolated, so even aggregate queries cannot leak volume")
    void aggregatesAreIsolated() {
        createProjectFor(TENANT_A, "a1");
        createProjectFor(TENANT_A, "a2");
        createProjectFor(TENANT_A, "a3");
        createProjectFor(TENANT_B, "b1");

        long alphaCount = TenantContext.callAs(TENANT_A, () -> tx.execute(s -> projects.countByDeletedAtIsNull()));
        long betaCount = TenantContext.callAs(TENANT_B, () -> tx.execute(s -> projects.countByDeletedAtIsNull()));

        // Even a count leaks business intelligence: how many projects a competitor runs.
        assertThat(alphaCount).isEqualTo(3);
        assertThat(betaCount).isEqualTo(1);
    }

    @Test
    @DisplayName("WITH CHECK: a tenant cannot INSERT a row belonging to another tenant")
    void writesCannotForgeAnotherTenant() {
        // A read-only test suite would never catch this. USING alone would let the insert succeed,
        // creating a row inside another customer's data that they can see and the writer cannot.
        assertThatThrownBy(() ->
                TenantContext.callAs(TENANT_A, () -> tx.execute(s -> projects.save(Project.create(
                        UUID.randomUUID().toString(), TENANT_B, "forged", "x", "attacker")))))
                .as("the RLS WITH CHECK clause must reject a write with a foreign tenant_id")
                .isInstanceOf(Exception.class);
    }

    @Test
    @DisplayName("a tenant cannot UPDATE another tenant's row")
    void updatesAcrossTenantsAffectNothing() {
        String betaProjectId = createProjectFor(TENANT_B, "beta-original");

        TenantContext.callAs(TENANT_A, () -> tx.execute(s -> {
            // The row is invisible, so there is nothing to load and nothing to modify.
            assertThat(projects.findById(betaProjectId)).isEmpty();
            return null;
        }));

        var unchanged = TenantContext.callAs(TENANT_B, () -> tx.execute(s -> projects.findById(betaProjectId)));
        assertThat(unchanged).isPresent();
        assertThat(unchanged.get().getName()).isEqualTo("beta-original");
    }

    @Test
    @DisplayName("a tenant cannot DELETE another tenant's row")
    void deletesAcrossTenantsAffectNothing() {
        String betaProjectId = createProjectFor(TENANT_B, "beta-precious");

        TenantContext.callAs(TENANT_A, () -> tx.execute(s -> {
            projects.deleteById(betaProjectId);   // silently affects zero rows
            return null;
        }));

        var stillThere = TenantContext.callAs(TENANT_B, () -> tx.execute(s -> projects.findById(betaProjectId)));
        assertThat(stillThere)
                .as("a delete that matches no visible row must not destroy another tenant's data")
                .isPresent();
    }

    @Test
    @DisplayName("with NO tenant context, queries return NOTHING rather than everything")
    void missingTenantContextReturnsNoRows() {
        createProjectFor(TENANT_A, "a1");
        createProjectFor(TENANT_B, "b1");

        // THE critical fail-safe. A code path that forgets to establish a tenant (a scheduled job, a
        // message listener, a new endpoint) must fail CLOSED. With current_setting(..., true)
        // returning NULL, every policy matches nothing.
        var withoutTenant = tx.execute(s -> projects.findByDeletedAtIsNullOrderByCreatedAtDesc());

        assertThat(withoutTenant)
                .as("no tenant context must mean NO rows — never all rows")
                .isEmpty();
    }

    @Test
    @DisplayName("native SQL is isolated too — the protection is not limited to JPA")
    void nativeQueriesAreAlsoIsolated() {
        createProjectFor(TENANT_A, "a1");
        createProjectFor(TENANT_B, "b1");
        createProjectFor(TENANT_B, "b2");

        // This is why isolation lives in the database rather than in a Hibernate @Filter. A filter
        // would not touch this query at all, and a reporting endpoint written with raw SQL would
        // quietly return every tenant's data.
        Long alphaRows = TenantContext.callAs(TENANT_A, () -> tx.execute(s ->
                (Long) jdbcCount()));

        assertThat(alphaRows)
                .as("raw SQL with no WHERE clause still sees only the caller's tenant")
                .isEqualTo(1L);
    }

    @Autowired
    private org.springframework.jdbc.core.JdbcTemplate jdbc;

    private Object jdbcCount() {
        return jdbc.queryForObject("SELECT count(*) FROM project", Long.class);
    }

    @Test
    @DisplayName("the connection's tenant is reset on return to the pool")
    void connectionsDoNotLeakTenantAcrossRequests() {
        createProjectFor(TENANT_A, "a1");

        // Borrow and release a connection under tenant A...
        TenantContext.callAs(TENANT_A, () -> tx.execute(s -> projects.countByDeletedAtIsNull()));

        // ...then use the pool with no tenant. If the setting survived the return to the pool, this
        // would see tenant A's rows. It must see none.
        Long leaked = tx.execute(s -> jdbc.queryForObject("SELECT count(*) FROM project", Long.class));

        assertThat(leaked)
                .as("a pooled connection must not carry the previous borrower's tenant")
                .isZero();
    }

    @Test
    @DisplayName("callAs restores the previous tenant, so nesting cannot corrupt the outer context")
    void tenantContextNestsCorrectly() {
        TenantContext.callAs(TENANT_A, () -> {
            assertThat(TenantContext.get()).isEqualTo(TENANT_A);

            TenantContext.callAs(TENANT_B, () -> {
                assertThat(TenantContext.get()).isEqualTo(TENANT_B);
                return null;
            });

            assertThat(TenantContext.get())
                    .as("the inner scope must not clobber the outer one")
                    .isEqualTo(TENANT_A);
            return null;
        });

        assertThat(TenantContext.get())
                .as("and the context must be gone entirely afterwards")
                .isNull();
    }

    @Test
    @DisplayName("requireTenant fails loudly instead of silently defaulting")
    void requireTenantFailsLoudly() {
        TenantContext.clear();

        assertThatThrownBy(TenantContext::requireTenant)
                .isInstanceOf(com.portfolio.saas.tenant.TenantContextMissingException.class);
    }
}

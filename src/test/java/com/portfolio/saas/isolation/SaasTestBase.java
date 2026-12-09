package com.portfolio.saas.isolation;

import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * Real Postgres, configured exactly the way production is.
 *
 * <p>The container is started with an init script that creates the restricted {@code saas_app} role
 * <b>before</b> migrations run, and the test wires the two data sources the same way the application
 * does: Flyway as the superuser, runtime as {@code saas_app}.
 *
 * <p>That fidelity is the entire point. Row-level security is bypassed by superusers and by table
 * owners, so a test that connected as the superuser would exercise a system in which every policy is
 * inert — and it would pass. The isolation tests in this package would be worthless. This is the
 * clearest case in the portfolio of a test setup where a convenient shortcut silently invalidates
 * the thing being tested.
 */
public abstract class SaasTestBase {

    protected static final PostgreSQLContainer<?> POSTGRES =
            new PostgreSQLContainer<>(DockerImageName.parse("postgres:16-alpine"))
                    .withDatabaseName("saas")
                    .withUsername("postgres")
                    .withPassword("postgres")
                    .withInitScript("db/init/00-create-app-role.sql");

    static {
        POSTGRES.start();
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        // Runtime: restricted role, subject to RLS.
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", () -> "saas_app");
        registry.add("spring.datasource.password", () -> "saas_app_password");

        // Migrations: elevated role, creates the tables and policies.
        registry.add("saas.datasource.migration.url", POSTGRES::getJdbcUrl);
        registry.add("saas.datasource.migration.username", POSTGRES::getUsername);
        registry.add("saas.datasource.migration.password", POSTGRES::getPassword);
    }
}

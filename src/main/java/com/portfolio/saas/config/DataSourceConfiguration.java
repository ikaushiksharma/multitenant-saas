package com.portfolio.saas.config;

import com.portfolio.saas.tenant.TenantAwareDataSource;
import com.zaxxer.hikari.HikariDataSource;
import javax.sql.DataSource;
import org.springframework.boot.autoconfigure.jdbc.DataSourceProperties;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;

/**
 * Two data sources, with different privileges. This split is a security control, not plumbing.
 *
 * <ul>
 *   <li><b>Migration data source</b> — owner/superuser credentials. Creates tables and RLS policies.
 *   <li><b>Runtime data source</b> — the restricted {@code saas_app} role, wrapped so every
 *       connection carries the current tenant.
 * </ul>
 *
 * <p>If the application ran with the migration credentials, Postgres would bypass every RLS policy
 * (owners and superusers are exempt) and the isolation would be silently non-existent — queries
 * would succeed, tests would pass, and cross-tenant reads would go unnoticed. Separating the two is
 * what makes the isolation real.
 */
@Configuration
public class DataSourceConfiguration {

    /** Elevated credentials, used only by Flyway at startup. */
    @Bean
    @ConfigurationProperties("saas.datasource.migration")
    public DataSourceProperties migrationDataSourceProperties() {
        return new DataSourceProperties();
    }

    @Bean
    public DataSource migrationDataSource(
            @org.springframework.beans.factory.annotation.Qualifier("migrationDataSourceProperties")
            DataSourceProperties properties) {
        return properties.initializeDataSourceBuilder().type(HikariDataSource.class).build();
    }

    @Bean
    @Primary
    @ConfigurationProperties("spring.datasource")
    public DataSourceProperties runtimeDataSourceProperties() {
        return new DataSourceProperties();
    }

    /**
     * The application's data source: restricted role plus tenant binding.
     *
     * <p>{@code @Primary} so JPA, transactions, and everything else use it by default. The only way
     * to reach the database with elevated rights is to ask for the migration bean explicitly, which
     * makes any such usage obvious in review.
     */
    @Bean
    @Primary
    public DataSource dataSource(
            @org.springframework.beans.factory.annotation.Qualifier("runtimeDataSourceProperties")
            DataSourceProperties properties) {
        HikariDataSource hikari = properties.initializeDataSourceBuilder()
                .type(HikariDataSource.class).build();
        hikari.setPoolName("saas-runtime");
        return new TenantAwareDataSource(hikari);
    }

    /** Points Flyway at the elevated data source rather than the restricted runtime one. */
    @Bean
    public org.springframework.boot.autoconfigure.flyway.FlywayConfigurationCustomizer flywayCustomizer(
            @org.springframework.beans.factory.annotation.Qualifier("migrationDataSource")
            DataSource migrationDataSource) {
        return configuration -> configuration.dataSource(migrationDataSource);
    }
}

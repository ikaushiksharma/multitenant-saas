package com.portfolio.saas.tenant;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.datasource.DelegatingDataSource;

/**
 * Binds the current tenant to every database connection, so Postgres row-level security can enforce
 * isolation.
 *
 * <p>This is the bridge between the application's notion of "who is asking" and the database's. RLS
 * policies read {@code current_setting('app.current_tenant')}; this class is what sets it.
 *
 * <p><b>Why a DataSource wrapper rather than only a Hibernate filter.</b> A Hibernate
 * {@code @Filter} appends {@code WHERE tenant_id = ?} to entity queries — but <em>only</em> to
 * entity queries. Native SQL, a {@code JdbcTemplate} call, a reporting query, a
 * {@code @Query(nativeQuery = true)} someone adds next year: none of them receive the filter, and
 * each is a silent cross-tenant leak. Setting the variable at the connection level means the
 * predicate applies to every statement that connection will ever execute, whichever layer wrote it.
 *
 * <p><b>Why the reset on close matters.</b> HikariCP pools connections, so {@code close()} returns
 * the connection rather than closing it. Without the reset, a connection still carrying tenant A's
 * setting could be handed to a request for tenant B — and if that request failed to set its own
 * tenant, it would read A's data. The reset makes that impossible rather than merely unlikely.
 *
 * <p><b>Why {@code set_config} rather than {@code SET}.</b> {@code SET app.current_tenant = '...'}
 * accepts no bind parameters, so the obvious implementation concatenates the tenant id into the SQL
 * text — a SQL injection sink the moment a tenant id derives from user input. {@code set_config()}
 * is an ordinary function call and takes parameters.
 */
public class TenantAwareDataSource extends DelegatingDataSource {

    private static final Logger log = LoggerFactory.getLogger(TenantAwareDataSource.class);

    static final String TENANT_SETTING = "app.current_tenant";

    public TenantAwareDataSource(DataSource target) {
        super(target);
    }

    @Override
    public Connection getConnection() throws SQLException {
        return prepare(super.getConnection());
    }

    @Override
    public Connection getConnection(String username, String password) throws SQLException {
        return prepare(super.getConnection(username, password));
    }

    private Connection prepare(Connection connection) throws SQLException {
        String tenantId = TenantContext.get();

        if (tenantId != null) {
            applyTenant(connection, tenantId);
        } else {
            // No tenant established. Explicitly clear rather than inheriting whatever the previous
            // borrower left behind. With the setting unset, current_setting(..., true) returns NULL
            // and every RLS policy matches nothing — the query returns zero rows instead of every
            // tenant's rows. The failure mode is an empty page, not a data breach.
            resetTenant(connection);
        }

        return ResetOnCloseConnection.wrap(connection);
    }

    private static void applyTenant(Connection connection, String tenantId) throws SQLException {
        try (var ps = connection.prepareStatement("SELECT set_config(?, ?, false)")) {
            ps.setString(1, TENANT_SETTING);
            ps.setString(2, tenantId);
            ps.execute();
        }
    }

    private static void resetTenant(Connection connection) throws SQLException {
        try (Statement st = connection.createStatement()) {
            st.execute("RESET " + TENANT_SETTING);
        }
    }

    /**
     * Dynamic proxy that resets the tenant setting when the connection is returned to the pool.
     *
     * <p>A proxy rather than a hand-written delegating class: {@link Connection} has over fifty
     * methods, and only {@code close()} needs different behaviour. Implementing the rest by hand
     * would be pure noise and a maintenance hazard on every JDBC version bump.
     */
    private record ResetOnCloseConnection(Connection delegate) implements InvocationHandler {

        static Connection wrap(Connection connection) {
            return (Connection) Proxy.newProxyInstance(
                    Connection.class.getClassLoader(),
                    new Class<?>[] {Connection.class},
                    new ResetOnCloseConnection(connection));
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            if ("close".equals(method.getName())) {
                try {
                    if (!delegate.isClosed()) {
                        resetTenant(delegate);
                    }
                } catch (SQLException e) {
                    // Never let a reset failure mask the caller's real outcome, but never hide it
                    // either: a connection returned to the pool with a stale tenant is a security
                    // issue, so it must be visible in the logs.
                    log.warn("Failed to reset tenant setting before returning connection to the pool", e);
                }
            }
            try {
                return method.invoke(delegate, args);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        }
    }
}

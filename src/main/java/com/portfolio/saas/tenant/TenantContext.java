package com.portfolio.saas.tenant;

/**
 * Holds the tenant for the current request.
 *
 * <p>Uses a plain {@link ThreadLocal} rather than an inheritable one. That is deliberate: an
 * {@code InheritableThreadLocal} would silently propagate the tenant into any thread spawned during
 * the request — an async task, a parallel stream's fork-join worker, a scheduled job — where it
 * would then be <em>stale</em> for whatever that thread does next. In a multi-tenant system a stale
 * tenant context is a cross-tenant data leak, so context must be propagated explicitly and
 * deliberately, never by accident.
 *
 * <p><b>Clearing is mandatory.</b> Servlet containers pool threads: a thread that finishes request A
 * without clearing carries A's tenant into request B. {@code TenantFilter} clears in a
 * {@code finally} block, and {@link #requireTenant()} fails loudly rather than defaulting, so a
 * missing context can never be mistaken for "all tenants".
 */
public final class TenantContext {

    private static final ThreadLocal<String> CURRENT = new ThreadLocal<>();

    private TenantContext() {
    }

    public static void set(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        CURRENT.set(tenantId);
    }

    /** @return the current tenant, or null if none is established */
    public static String get() {
        return CURRENT.get();
    }

    /**
     * @throws TenantContextMissingException if no tenant is established
     */
    public static String requireTenant() {
        String tenantId = CURRENT.get();
        if (tenantId == null) {
            // Fail loudly. Returning a default or null here would let a query run without tenant
            // scoping, which is precisely the failure this whole design exists to prevent.
            throw new TenantContextMissingException();
        }
        return tenantId;
    }

    /** MUST be called in a finally block. See the class note on pooled threads. */
    public static void clear() {
        CURRENT.remove();
    }

    /** Runs an action under a specific tenant, restoring the previous context afterwards. */
    public static <T> T callAs(String tenantId, java.util.function.Supplier<T> action) {
        String previous = CURRENT.get();
        try {
            set(tenantId);
            return action.get();
        } finally {
            if (previous == null) {
                clear();
            } else {
                CURRENT.set(previous);
            }
        }
    }
}

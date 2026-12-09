package com.portfolio.saas.tenant;

/**
 * Thrown when tenant-scoped work is attempted with no tenant established.
 *
 * <p>Treated as a server error (500), not a client error. It always indicates a bug — a code path
 * that reached the data layer without going through tenant resolution — and it must be loud enough
 * to be noticed and fixed rather than degrading into an empty result set.
 */
public class TenantContextMissingException extends RuntimeException {

    public TenantContextMissingException() {
        super("No tenant context established for the current thread. "
                + "Tenant-scoped operations must run inside a request with a resolved tenant, "
                + "or explicitly via TenantContext.callAs(...).");
    }
}

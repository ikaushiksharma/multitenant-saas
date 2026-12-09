package com.portfolio.saas.domain;

import java.util.Set;

/**
 * Tenant-scoped roles, ordered from most to least privileged.
 *
 * <p>Privilege is modelled as <em>implication</em> rather than as a flat set: an OWNER implicitly
 * has every ADMIN permission. Encoding that here means a {@code @PreAuthorize} check can ask
 * "at least ADMIN?" instead of enumerating {@code hasAnyRole('OWNER','ADMIN')} at every call site —
 * which is the version that goes stale the moment a new role is added and silently starts denying
 * or, worse, allowing the wrong people.
 */
public enum Role {

    /** Full control, including billing and tenant deletion. */
    OWNER(3),

    /** Manages users and all resources; cannot delete the tenant. */
    ADMIN(2),

    /** Creates and edits resources they have access to. */
    MEMBER(1),

    /** Read-only. */
    VIEWER(0);

    private final int rank;

    Role(int rank) {
        this.rank = rank;
    }

    /** True if this role has at least the privileges of {@code other}. */
    public boolean isAtLeast(Role other) {
        return this.rank >= other.rank;
    }

    /**
     * Every authority this role grants, including inherited ones.
     *
     * <p>Expanding the hierarchy into concrete authorities at token-issue time means Spring
     * Security's checks stay simple string comparisons, with no custom voter and no runtime
     * hierarchy lookup on the request path.
     */
    public Set<String> authorities() {
        return java.util.Arrays.stream(values())
                .filter(this::isAtLeast)
                .map(r -> "ROLE_" + r.name())
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }
}

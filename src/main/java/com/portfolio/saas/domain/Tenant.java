package com.portfolio.saas.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * Tenant metadata.
 *
 * <p>Deliberately NOT under row-level security: login has to resolve a tenant <em>before</em> any
 * tenant context can exist, so this table must be readable without one. It holds no customer data.
 */
@Entity
@Table(name = "tenant")
public class Tenant {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 64)
    private String id;

    @Column(name = "name", nullable = false, length = 255)
    private String name;

    @Column(name = "plan", nullable = false, length = 32)
    private String plan = "FREE";

    @Column(name = "active", nullable = false)
    private boolean active = true;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected Tenant() {
    }

    public static Tenant create(String id, String name, String plan) {
        var tenant = new Tenant();
        tenant.id = id;
        tenant.name = name;
        tenant.plan = plan;
        return tenant;
    }

    public String getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getPlan() {
        return plan;
    }

    public boolean isActive() {
        return active;
    }
}

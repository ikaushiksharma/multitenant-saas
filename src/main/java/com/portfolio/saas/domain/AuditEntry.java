package com.portfolio.saas.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * An immutable record of a security-relevant action.
 *
 * <p>There are no setters and no update methods by design. An audit log that can be edited is not
 * an audit log — its value comes entirely from being append-only. The application role is granted
 * INSERT and SELECT on this table in a real deployment; UPDATE and DELETE would be withheld at the
 * grant level so even a compromised application cannot rewrite history.
 *
 * <p>Failures are recorded as well as successes: a run of denied attempts is often the only signal
 * that an attack is in progress, and a log containing only successes cannot show it.
 */
@Entity
@Table(name = "audit_log")
public class AuditEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id")
    private Long id;

    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId;

    @Column(name = "actor_id", length = 64)
    private String actorId;

    @Column(name = "action", nullable = false, length = 64)
    private String action;

    @Column(name = "resource", nullable = false, length = 64)
    private String resource;

    @Column(name = "resource_id", length = 64)
    private String resourceId;

    @Column(name = "outcome", nullable = false, length = 16)
    private String outcome;

    @Column(name = "detail")
    private String detail;

    @Column(name = "ip_address", length = 64)
    private String ipAddress;

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt = Instant.now();

    protected AuditEntry() {
    }

    public static AuditEntry of(String tenantId, String actorId, String action, String resource,
                                String resourceId, String outcome, String detail, String ipAddress) {
        var entry = new AuditEntry();
        entry.tenantId = tenantId;
        entry.actorId = actorId;
        entry.action = action;
        entry.resource = resource;
        entry.resourceId = resourceId;
        entry.outcome = outcome;
        entry.detail = detail;
        entry.ipAddress = ipAddress;
        entry.occurredAt = Instant.now();
        return entry;
    }

    public Long getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getActorId() {
        return actorId;
    }

    public String getAction() {
        return action;
    }

    public String getResource() {
        return resource;
    }

    public String getResourceId() {
        return resourceId;
    }

    public String getOutcome() {
        return outcome;
    }

    public String getDetail() {
        return detail;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }
}

package com.portfolio.saas.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;

/** The tenant-scoped business entity used to demonstrate isolation, RBAC, and auditing. */
@Entity
@Table(name = "project")
public class Project {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 64)
    private String id;

    /**
     * Written by the application AND enforced by the RLS WITH CHECK clause.
     *
     * <p>The column is not merely informational: even if application code set the wrong value,
     * Postgres rejects the write because it does not match {@code app.current_tenant}. That is the
     * difference between a convention and a guarantee.
     */
    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId;

    @Column(name = "name", nullable = false, length = 255)
    private String name;

    @Column(name = "description")
    private String description;

    @Column(name = "status", nullable = false, length = 32)
    private String status = "ACTIVE";

    @Column(name = "created_by", nullable = false, length = 64)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    /** Soft delete: a hard delete destroys the audit trail and makes recovery impossible. */
    @Column(name = "deleted_at")
    private Instant deletedAt;

    @Version
    @Column(name = "version", nullable = false)
    private long version;

    protected Project() {
    }

    public static Project create(String id, String tenantId, String name,
                                 String description, String createdBy) {
        var project = new Project();
        project.id = id;
        project.tenantId = tenantId;
        project.name = name;
        project.description = description;
        project.createdBy = createdBy;
        project.status = "ACTIVE";
        return project;
    }

    public void rename(String name, String description) {
        this.name = name;
        this.description = description;
        this.updatedAt = Instant.now();
    }

    public void archive() {
        this.status = "ARCHIVED";
        this.updatedAt = Instant.now();
    }

    public void softDelete() {
        this.deletedAt = Instant.now();
        this.status = "DELETED";
        this.updatedAt = Instant.now();
    }

    public boolean isDeleted() {
        return deletedAt != null;
    }

    public String getId() {
        return id;
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getName() {
        return name;
    }

    public String getDescription() {
        return description;
    }

    public String getStatus() {
        return status;
    }

    public String getCreatedBy() {
        return createdBy;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getDeletedAt() {
        return deletedAt;
    }

    public long getVersion() {
        return version;
    }
}

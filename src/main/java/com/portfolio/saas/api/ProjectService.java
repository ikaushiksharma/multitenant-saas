package com.portfolio.saas.api;

import com.portfolio.saas.audit.AuditService;
import com.portfolio.saas.domain.Project;
import com.portfolio.saas.domain.ProjectRepository;
import com.portfolio.saas.tenant.TenantContext;
import java.util.List;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Business logic for projects.
 *
 * <p>Two independent controls apply to every method here, and the distinction matters:
 *
 * <ul>
 *   <li><b>{@code @PreAuthorize} — authorisation.</b> "Is this user allowed to perform this action?"
 *   <li><b>Row-level security — isolation.</b> "Which rows can this user's tenant even see?"
 * </ul>
 *
 * <p>Neither substitutes for the other. RBAC without isolation lets an admin of tenant A delete
 * tenant B's project (they <em>are</em> an admin, after all). Isolation without RBAC lets a VIEWER
 * delete their own tenant's data. Notice that no method takes or checks a tenant id — the database
 * applies that predicate, so it cannot be forgotten.
 */
@Service
public class ProjectService {

    private final ProjectRepository projects;
    private final AuditService audit;

    public ProjectService(ProjectRepository projects, AuditService audit) {
        this.projects = projects;
        this.audit = audit;
    }

    /** Any authenticated role may read; VIEWER exists precisely for this. */
    @PreAuthorize("hasRole('VIEWER')")
    @Transactional(readOnly = true)
    public List<Project> list() {
        return projects.findByDeletedAtIsNullOrderByCreatedAtDesc();
    }

    @PreAuthorize("hasRole('VIEWER')")
    @Transactional(readOnly = true)
    public Project get(String id) {
        return projects.findByIdAndDeletedAtIsNull(id)
                .orElseThrow(() -> new ProjectNotFoundException(id));
    }

    /**
     * Requires at least MEMBER.
     *
     * <p>{@code hasRole('MEMBER')} is sufficient rather than {@code hasAnyRole('OWNER','ADMIN',
     * 'MEMBER')} because the role hierarchy is expanded into concrete authorities when the token is
     * issued: an OWNER's token literally carries ROLE_MEMBER. Enumerating roles at each call site is
     * the version that silently breaks when a new role appears.
     */
    @PreAuthorize("hasRole('MEMBER')")
    @Transactional
    public Project create(String name, String description) {
        String tenantId = TenantContext.requireTenant();
        String actorId = currentUserId();

        var project = projects.save(Project.create(
                UUID.randomUUID().toString(), tenantId, name, description, actorId));

        audit.record(tenantId, actorId, "CREATE", "PROJECT", project.getId(), "SUCCESS",
                "name=" + name, null);
        return project;
    }

    @PreAuthorize("hasRole('MEMBER')")
    @Transactional
    public Project update(String id, String name, String description) {
        var project = get(id);
        project.rename(name, description);

        audit.record(TenantContext.requireTenant(), currentUserId(), "UPDATE", "PROJECT",
                id, "SUCCESS", "name=" + name, null);
        return project;
    }

    /** Deletion is restricted to ADMIN and above: it is the most destructive action available. */
    @PreAuthorize("hasRole('ADMIN')")
    @Transactional
    public void delete(String id) {
        var project = get(id);
        // Soft delete. A hard delete would destroy the audit trail's referent and make any
        // "restore my data" request impossible to honour.
        project.softDelete();

        audit.record(TenantContext.requireTenant(), currentUserId(), "DELETE", "PROJECT",
                id, "SUCCESS", null, null);
    }

    @PreAuthorize("hasRole('MEMBER')")
    @Transactional
    public Project archive(String id) {
        var project = get(id);
        project.archive();

        audit.record(TenantContext.requireTenant(), currentUserId(), "ARCHIVE", "PROJECT",
                id, "SUCCESS", null, null);
        return project;
    }

    @PreAuthorize("hasRole('VIEWER')")
    @Transactional(readOnly = true)
    public long count() {
        return projects.countByDeletedAtIsNull();
    }

    private static String currentUserId() {
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication == null ? null : authentication.getName();
    }

    public static class ProjectNotFoundException extends RuntimeException {
        public ProjectNotFoundException(String id) {
            // Deliberately does NOT distinguish "does not exist" from "belongs to another tenant".
            // Saying "forbidden" for the latter would confirm the id exists somewhere, which is an
            // enumeration oracle across tenant boundaries.
            super("Project not found: " + id);
        }
    }
}

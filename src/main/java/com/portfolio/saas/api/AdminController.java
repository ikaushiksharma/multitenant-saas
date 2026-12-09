package com.portfolio.saas.api;

import com.portfolio.saas.audit.AuditService;
import com.portfolio.saas.domain.AuditEntry;
import com.portfolio.saas.flags.FeatureFlagService;
import java.util.List;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Tenant administration. Every endpoint is both RBAC-gated and RLS-scoped. */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final AuditService audit;
    private final FeatureFlagService flags;

    public AdminController(AuditService audit, FeatureFlagService flags) {
        this.audit = audit;
        this.flags = flags;
    }

    /**
     * The audit trail for the caller's own tenant.
     *
     * <p>RLS makes this safe to expose: the query has no tenant predicate, yet it is structurally
     * incapable of returning another tenant's entries.
     */
    @GetMapping("/audit")
    @PreAuthorize("hasRole('ADMIN')")
    public List<AuditView> recentAudit() {
        return audit.recent().stream().map(AuditView::from).toList();
    }

    @GetMapping("/audit/{resource}/{resourceId}")
    @PreAuthorize("hasRole('ADMIN')")
    public List<AuditView> auditForResource(@PathVariable String resource,
                                            @PathVariable String resourceId) {
        return audit.forResource(resource, resourceId).stream().map(AuditView::from).toList();
    }

    @GetMapping("/flags")
    @PreAuthorize("hasRole('VIEWER')")
    public Map<String, Boolean> flags() {
        return flags.allForCurrentTenant();
    }

    /** Only an OWNER may change what the tenant has paid for. */
    @PutMapping("/flags/{key}")
    @PreAuthorize("hasRole('OWNER')")
    public Map<String, Object> setFlag(@PathVariable String key, @RequestParam boolean enabled) {
        var flag = flags.set(key, enabled);
        return Map.of("flag", key, "enabled", flag.isEnabled());
    }

    public record AuditView(String action, String resource, String resourceId, String outcome,
                            String actorId, String detail, String occurredAt) {

        static AuditView from(AuditEntry entry) {
            return new AuditView(entry.getAction(), entry.getResource(), entry.getResourceId(),
                    entry.getOutcome(), entry.getActorId(), entry.getDetail(),
                    entry.getOccurredAt().toString());
        }
    }
}

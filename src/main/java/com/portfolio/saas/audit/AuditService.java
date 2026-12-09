package com.portfolio.saas.audit;

import com.portfolio.saas.domain.AuditEntry;
import com.portfolio.saas.domain.AuditLogRepository;
import com.portfolio.saas.tenant.TenantContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writes audit entries.
 *
 * <p><b>{@code REQUIRES_NEW} is the important decision here.</b> An audit entry must survive the
 * rollback of the operation it describes — and the operations most worth auditing are exactly the
 * ones that fail. A denied access attempt rolls back its transaction; if the audit write shared that
 * transaction it would roll back too, and the security log would contain successes only, which is
 * precisely the log an attacker would want.
 *
 * <p>The cost is that a committed audit entry may describe an operation that ultimately failed. That
 * is the right direction to err: an extra entry is noise, a missing one is a blind spot.
 */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);

    private final AuditLogRepository repository;

    public AuditService(AuditLogRepository repository) {
        this.repository = repository;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(String tenantId, String actorId, String action, String resource,
                       String resourceId, String outcome, String detail, String ipAddress) {
        try {
            // The write must run under the tenant it describes, or the RLS WITH CHECK clause
            // rejects it. callAs makes that explicit rather than depending on ambient state.
            TenantContext.callAs(tenantId, () -> repository.save(AuditEntry.of(
                    tenantId, actorId, action, resource, resourceId, outcome, detail, ipAddress)));
        } catch (Exception e) {
            // Auditing must never break the request it is auditing. A failure here is logged so it
            // is visible, but it is not allowed to turn a successful operation into a 500.
            log.error("Failed to write audit entry: {} {} {} for tenant {}",
                    action, resource, resourceId, tenantId, e);
        }
    }

    @Transactional(readOnly = true)
    public java.util.List<AuditEntry> recent() {
        return repository.findTop100ByOrderByOccurredAtDesc();
    }

    @Transactional(readOnly = true)
    public java.util.List<AuditEntry> forResource(String resource, String resourceId) {
        return repository.findByResourceAndResourceIdOrderByOccurredAtDesc(resource, resourceId);
    }
}

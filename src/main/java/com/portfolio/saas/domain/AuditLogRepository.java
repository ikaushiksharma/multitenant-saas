package com.portfolio.saas.domain;

import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditLogRepository extends JpaRepository<AuditEntry, Long> {

    List<AuditEntry> findTop100ByOrderByOccurredAtDesc();

    List<AuditEntry> findByResourceAndResourceIdOrderByOccurredAtDesc(String resource, String resourceId);
}

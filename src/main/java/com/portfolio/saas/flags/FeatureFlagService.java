package com.portfolio.saas.flags;

import com.portfolio.saas.domain.FeatureFlag;
import com.portfolio.saas.domain.FeatureFlagRepository;
import com.portfolio.saas.tenant.TenantContext;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Per-tenant feature toggles.
 *
 * <p>Flags are stored in a tenant-scoped, RLS-protected table rather than in a config file, because
 * a config file cannot express "enabled for customer A, disabled for customer B" without a redeploy.
 * Being under RLS also means one tenant can never enumerate another's configuration — which would
 * otherwise leak the shape of their contract and roadmap.
 */
@Service
public class FeatureFlagService {

    private final FeatureFlagRepository repository;

    public FeatureFlagService(FeatureFlagRepository repository) {
        this.repository = repository;
    }

    @Transactional(readOnly = true)
    public boolean isEnabled(String flagKey) {
        String tenantId = TenantContext.requireTenant();
        return repository.findById(new FeatureFlag.Key(tenantId, flagKey))
                .map(FeatureFlag::isEnabled)
                // Default OFF. An unknown flag must never accidentally expose an unfinished feature;
                // defaulting to enabled turns a typo into a production incident.
                .orElse(false);
    }

    @Transactional(readOnly = true)
    public Map<String, Boolean> allForCurrentTenant() {
        return repository.findAll().stream()
                .collect(Collectors.toMap(f -> f.getId().getFlagKey(), FeatureFlag::isEnabled));
    }

    @Transactional
    public FeatureFlag set(String flagKey, boolean enabled) {
        String tenantId = TenantContext.requireTenant();
        return repository.save(new FeatureFlag(tenantId, flagKey, enabled));
    }
}

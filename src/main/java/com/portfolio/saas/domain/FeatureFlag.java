package com.portfolio.saas.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import java.io.Serializable;
import java.util.Objects;

/** Per-tenant feature toggle. Also under RLS, so a tenant can never read another's configuration. */
@Entity
@Table(name = "feature_flag")
public class FeatureFlag {

    @EmbeddedId
    private Key id;

    @Column(name = "enabled", nullable = false)
    private boolean enabled;

    protected FeatureFlag() {
    }

    public FeatureFlag(String tenantId, String flagKey, boolean enabled) {
        this.id = new Key(tenantId, flagKey);
        this.enabled = enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public Key getId() {
        return id;
    }

    public boolean isEnabled() {
        return enabled;
    }

    @Embeddable
    public static class Key implements Serializable {

        @Column(name = "tenant_id", nullable = false, length = 64)
        private String tenantId;

        @Column(name = "flag_key", nullable = false, length = 64)
        private String flagKey;

        protected Key() {
        }

        public Key(String tenantId, String flagKey) {
            this.tenantId = tenantId;
            this.flagKey = flagKey;
        }

        public String getTenantId() {
            return tenantId;
        }

        public String getFlagKey() {
            return flagKey;
        }

        // Mandatory for a JPA composite key: Hibernate uses them for persistence-context identity.
        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Key key)) {
                return false;
            }
            return Objects.equals(tenantId, key.tenantId) && Objects.equals(flagKey, key.flagKey);
        }

        @Override
        public int hashCode() {
            return Objects.hash(tenantId, flagKey);
        }
    }
}

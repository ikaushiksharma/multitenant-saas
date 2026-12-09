package com.portfolio.saas.domain;

import org.springframework.data.jpa.repository.JpaRepository;

public interface FeatureFlagRepository extends JpaRepository<FeatureFlag, FeatureFlag.Key> {
}

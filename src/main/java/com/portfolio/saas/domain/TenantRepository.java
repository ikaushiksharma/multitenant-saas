package com.portfolio.saas.domain;

import org.springframework.data.jpa.repository.JpaRepository;

/** The tenant table is not under RLS: login must resolve a tenant before any context exists. */
public interface TenantRepository extends JpaRepository<Tenant, String> {
}

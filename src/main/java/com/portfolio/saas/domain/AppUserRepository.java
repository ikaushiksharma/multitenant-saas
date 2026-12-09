package com.portfolio.saas.domain;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Note what is absent: no method takes a tenant id, and no query contains {@code WHERE tenant_id}.
 *
 * <p>That is the payoff of enforcing isolation in the database. A developer cannot forget the tenant
 * predicate, because there is no tenant predicate to forget — Postgres applies it to every statement
 * on the connection. Compare with the alternative, where every signature carries a tenant id and one
 * omission anywhere in the codebase is a cross-tenant breach.
 */
public interface AppUserRepository extends JpaRepository<AppUser, String> {

    /** Two tenants may each have alice@example.com; each request sees only its own. */
    Optional<AppUser> findByEmail(String email);

    List<AppUser> findByActiveTrue();
}

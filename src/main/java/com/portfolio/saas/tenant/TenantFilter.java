package com.portfolio.saas.tenant;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.MDC;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Establishes the tenant for the request from the <em>verified</em> JWT.
 *
 * <p><b>The tenant comes from the signed token, never from a header.</b> A header such as
 * {@code X-Tenant-Id} is entirely under the caller's control: anyone could set it to another
 * customer's id and, since every downstream isolation control trusts the tenant context, walk
 * straight into that customer's data. Reading it from the token means the value is covered by the
 * signature and cannot be altered without the signing key.
 *
 * <p>The {@code finally} block is not optional. Servlet containers reuse threads, so a request that
 * exits without clearing leaves its tenant bound to a thread that will serve someone else next.
 *
 * <p><b>Deliberately NOT a {@code @Component}.</b> Spring Boot auto-registers any {@code Filter}
 * bean into the main servlet chain, where it would run <em>before</em> Spring Security has
 * authenticated anything — so the SecurityContext would be empty and no tenant would be set. Worse,
 * {@link OncePerRequestFilter} marks the request as already filtered on that first pass, so the
 * correctly-ordered invocation inside the security chain would be SKIPPED entirely. The result is a
 * filter that appears to be wired up and silently never does its job. It is instantiated explicitly
 * in {@code SecurityConfiguration} instead, so it exists in exactly one chain, in the right place.
 */
public class TenantFilter extends OncePerRequestFilter {

    /** Claim carrying the tenant id. Must match what {@code JwtIssuer} writes. */
    static final String TENANT_CLAIM = "tid";

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        try {
            var authentication = SecurityContextHolder.getContext().getAuthentication();

            if (authentication instanceof JwtAuthenticationToken jwtAuth) {
                Jwt jwt = jwtAuth.getToken();
                String tenantId = jwt.getClaimAsString(TENANT_CLAIM);

                if (tenantId != null && !tenantId.isBlank()) {
                    TenantContext.set(tenantId);
                    // Put both ids in the logging context so every log line for this request is
                    // attributable. During a suspected cross-tenant incident, "which tenant did
                    // this request act as?" has to be answerable from the logs alone.
                    MDC.put("tenantId", tenantId);
                    MDC.put("userId", jwt.getSubject());
                }
            }

            chain.doFilter(request, response);

        } finally {
            // MANDATORY. Pooled threads mean a leaked context becomes the NEXT request's tenant.
            TenantContext.clear();
            MDC.remove("tenantId");
            MDC.remove("userId");
        }
    }
}

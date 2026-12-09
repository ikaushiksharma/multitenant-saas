package com.portfolio.saas.api;

import com.portfolio.saas.auth.AuthenticationFailedException;
import com.portfolio.saas.auth.TokenReuseException;
import com.portfolio.saas.tenant.TenantContextMissingException;
import java.time.Instant;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Maps exceptions to HTTP responses.
 *
 * <p>The interesting decisions here are all about <b>what NOT to tell the caller</b>. Error
 * responses are an information channel, and in a multi-tenant system a slightly-too-helpful message
 * is a data leak in miniature.
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    /**
     * A missing resource returns <b>404, never 403</b>.
     *
     * <p>This is the important one. If asking for another tenant's project id returned 403
     * "forbidden", the response would confirm that the id <em>exists somewhere</em> — turning the
     * endpoint into a cross-tenant existence oracle. An attacker could enumerate ids and map a
     * competitor's resources without ever reading one. 404 makes "not yours" and "not real"
     * indistinguishable.
     */
    @ExceptionHandler(ProjectService.ProjectNotFoundException.class)
    public ResponseEntity<Map<String, Object>> notFound(ProjectService.ProjectNotFoundException e) {
        return problem(HttpStatus.NOT_FOUND, "Not Found", "The requested resource does not exist");
    }

    @ExceptionHandler(AuthenticationFailedException.class)
    public ResponseEntity<Map<String, Object>> authFailed(AuthenticationFailedException e) {
        // The exception's own message is already deliberately uninformative; it is not echoed here
        // either, so the two can never drift apart.
        return problem(HttpStatus.UNAUTHORIZED, "Unauthorized", "Invalid credentials");
    }

    /**
     * Token reuse gets its own response so a client SDK can react correctly: this is not "your token
     * expired, refresh it" but "your session was compromised, sign in again". Collapsing it into a
     * generic 401 would send the client into a refresh loop against a revoked family.
     */
    @ExceptionHandler(TokenReuseException.class)
    public ResponseEntity<Map<String, Object>> tokenReuse(TokenReuseException e) {
        return problem(HttpStatus.UNAUTHORIZED, "Session Revoked",
                "Refresh token reuse detected. All sessions have been revoked; please sign in again.");
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, Object>> accessDenied(AccessDeniedException e) {
        // 403 is correct HERE: the caller is authenticated and the resource is theirs, they simply
        // lack the role. No cross-tenant information is disclosed by admitting that.
        return problem(HttpStatus.FORBIDDEN, "Forbidden", "Insufficient privileges for this action");
    }

    /**
     * Always a bug: a code path reached the data layer without a tenant. Logged loudly, reported
     * blandly.
     */
    @ExceptionHandler(TenantContextMissingException.class)
    public ResponseEntity<Map<String, Object>> tenantMissing(TenantContextMissingException e) {
        log.error("BUG: tenant-scoped operation attempted with no tenant context", e);
        return problem(HttpStatus.INTERNAL_SERVER_ERROR, "Internal Server Error",
                "An unexpected error occurred");
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> badRequest(IllegalArgumentException e) {
        return problem(HttpStatus.BAD_REQUEST, "Bad Request", e.getMessage());
    }

    private static ResponseEntity<Map<String, Object>> problem(HttpStatus status, String title,
                                                               String detail) {
        // RFC 9457 problem detail: a stable, machine-readable error contract.
        return ResponseEntity.status(status)
                .header("Content-Type", "application/problem+json")
                .body(Map.of(
                        "type", "https://httpstatuses.io/" + status.value(),
                        "title", title,
                        "status", status.value(),
                        "detail", detail,
                        "timestamp", Instant.now().toString()));
    }
}

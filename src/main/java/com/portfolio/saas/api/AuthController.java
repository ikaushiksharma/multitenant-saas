package com.portfolio.saas.api;

import com.portfolio.saas.auth.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/login")
    public AuthService.TokenPair login(@Valid @RequestBody LoginRequest request,
                                       HttpServletRequest httpRequest) {
        return authService.login(request.tenantId(), request.email(), request.password(),
                clientIp(httpRequest));
    }

    @PostMapping("/refresh")
    public AuthService.TokenPair refresh(@Valid @RequestBody RefreshRequest request,
                                         HttpServletRequest httpRequest) {
        return authService.refresh(request.refreshToken(), clientIp(httpRequest));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@Valid @RequestBody RefreshRequest request,
                                       HttpServletRequest httpRequest) {
        authService.logout(request.refreshToken(), clientIp(httpRequest));
        return ResponseEntity.noContent().build();
    }

    private static String clientIp(HttpServletRequest request) {
        return request.getRemoteAddr();
    }

    /**
     * Tenant is explicit rather than derived from the email, because the same address may exist in
     * several tenants. Looking it up globally would leak which customers a person belongs to.
     */
    public record LoginRequest(
            @NotBlank String tenantId,
            @NotBlank @Email String email,
            @NotBlank String password) {
    }

    public record RefreshRequest(@NotBlank String refreshToken) {
    }
}

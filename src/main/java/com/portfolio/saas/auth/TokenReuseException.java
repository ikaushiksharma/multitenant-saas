package com.portfolio.saas.auth;

/**
 * Thrown when an already-consumed refresh token is presented again.
 *
 * <p>A distinct type from {@link AuthenticationFailedException} because it means something entirely
 * different: not "wrong credentials" but "this credential has been duplicated". It warrants an
 * alert, not just a 401.
 */
public class TokenReuseException extends RuntimeException {

    public TokenReuseException() {
        super("Refresh token reuse detected. All sessions in this family have been revoked; "
                + "please sign in again.");
    }
}

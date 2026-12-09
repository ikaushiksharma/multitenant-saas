package com.portfolio.saas.auth;

/** Generic authentication failure. The message is deliberately uninformative — see AuthService. */
public class AuthenticationFailedException extends RuntimeException {

    public AuthenticationFailedException(String message) {
        super(message);
    }
}

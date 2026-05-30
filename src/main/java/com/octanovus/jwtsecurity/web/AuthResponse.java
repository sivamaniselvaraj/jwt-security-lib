package com.octanovus.jwtsecurity.web;

/** Response carrying the issued token and metadata the client needs to use it. */
public class AuthResponse {

    private String accessToken;
    private String tokenType = "Bearer";
    private long expiresInMs;

    public AuthResponse() {
    }

    public AuthResponse(String accessToken, long expiresInMs) {
        this.accessToken = accessToken;
        this.expiresInMs = expiresInMs;
    }

    public String getAccessToken() {
        return accessToken;
    }

    public void setAccessToken(String accessToken) {
        this.accessToken = accessToken;
    }

    public String getTokenType() {
        return tokenType;
    }

    public void setTokenType(String tokenType) {
        this.tokenType = tokenType;
    }

    public long getExpiresInMs() {
        return expiresInMs;
    }

    public void setExpiresInMs(long expiresInMs) {
        this.expiresInMs = expiresInMs;
    }
}

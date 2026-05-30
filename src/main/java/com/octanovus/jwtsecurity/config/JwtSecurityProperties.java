package com.octanovus.jwtsecurity.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * Configuration for the JWT security library, bound from properties prefixed
 * with {@code jwt.security}. Example:
 *
 * <pre>
 * jwt.security.secret=&lt;base64 secret, &gt;= 256 bits&gt;
 * jwt.security.expiration-ms=3600000
 * jwt.security.header=Authorization
 * jwt.security.prefix=Bearer
 * jwt.security.public-paths=/api/auth/**,/actuator/health
 * </pre>
 */
@ConfigurationProperties(prefix = "jwt.security")
public class JwtSecurityProperties {

    /**
     * Operating mode of the library in this service.
     *
     * <ul>
     *   <li>{@code ISSUER} — this is the auth service: it has a user store and the
     *       login endpoint, verifies credentials, and signs tokens. It also validates
     *       incoming tokens.</li>
     *   <li>{@code VALIDATE_ONLY} — this is a downstream resource service: it only
     *       verifies incoming tokens and authorizes from their claims. No login
     *       endpoint, no UserDetailsService or database required.</li>
     * </ul>
     */
    public enum Mode {
        ISSUER,
        VALIDATE_ONLY
    }

    /** Whether this service issues tokens (auth server) or only validates them (resource server). */
    private Mode mode = Mode.VALIDATE_ONLY;

    /** Base64-encoded HMAC secret. MUST be at least 256 bits (32 bytes) for HS256. */
    private String secret;

    /** Access-token lifetime in milliseconds. Defaults to 1 hour. */
    private long expirationMs = 3_600_000L;

    /** HTTP header carrying the token. */
    private String header = "Authorization";

    /** Token scheme prefix; a single trailing space is assumed between this and the token. */
    private String prefix = "Bearer";

    /** Ant-style paths that bypass authentication (e.g. the login endpoint). */
    private List<String> publicPaths = new ArrayList<>(List.of("/api/auth/**"));

    /** Whether the library should expose its built-in /login endpoint. */
    private boolean exposeLoginEndpoint = true;

    /** Base path for the built-in auth controller, when enabled. */
    private String loginPath = "/api/auth/login";

    /** Whether the library should expose its built-in user-info ("who am I") endpoint. */
    private boolean exposeUserInfoEndpoint = true;

    /**
     * Path of the built-in user-info endpoint. Kept outside the default public paths so
     * it is protected (only an authenticated caller can read their own token's details).
     */
    private String userInfoPath = "/api/me";

    public Mode getMode() {
        return mode;
    }

    public void setMode(Mode mode) {
        this.mode = mode;
    }

    public String getSecret() {
        return secret;
    }

    public void setSecret(String secret) {
        this.secret = secret;
    }

    public long getExpirationMs() {
        return expirationMs;
    }

    public void setExpirationMs(long expirationMs) {
        this.expirationMs = expirationMs;
    }

    public String getHeader() {
        return header;
    }

    public void setHeader(String header) {
        this.header = header;
    }

    public String getPrefix() {
        return prefix;
    }

    public void setPrefix(String prefix) {
        this.prefix = prefix;
    }

    public List<String> getPublicPaths() {
        return publicPaths;
    }

    public void setPublicPaths(List<String> publicPaths) {
        this.publicPaths = publicPaths;
    }

    public boolean isExposeLoginEndpoint() {
        return exposeLoginEndpoint;
    }

    public void setExposeLoginEndpoint(boolean exposeLoginEndpoint) {
        this.exposeLoginEndpoint = exposeLoginEndpoint;
    }

    public String getLoginPath() {
        return loginPath;
    }

    public void setLoginPath(String loginPath) {
        this.loginPath = loginPath;
    }

    public boolean isExposeUserInfoEndpoint() {
        return exposeUserInfoEndpoint;
    }

    public void setExposeUserInfoEndpoint(boolean exposeUserInfoEndpoint) {
        this.exposeUserInfoEndpoint = exposeUserInfoEndpoint;
    }

    public String getUserInfoPath() {
        return userInfoPath;
    }

    public void setUserInfoPath(String userInfoPath) {
        this.userInfoPath = userInfoPath;
    }

    /** Convenience: the header value prefix including its trailing space. */
    public String prefixWithSpace() {
        return prefix.endsWith(" ") ? prefix : prefix + " ";
    }
}

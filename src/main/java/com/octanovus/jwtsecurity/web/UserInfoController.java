package com.octanovus.jwtsecurity.web;

import com.octanovus.jwtsecurity.config.JwtSecurityProperties;
import com.octanovus.jwtsecurity.jwt.JwtUtil;
import com.octanovus.jwtsecurity.web.dto.UserInfo;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes a "who am I" endpoint that returns the user details decoded from the
 * caller's JWT: username, roles, issued-at, and expiry.
 *
 * <p>The path is bound from {@code jwt.security.user-info-path} (default {@code /api/me}).
 * It is deliberately not under the default public path {@code /api/auth/**}, so it is a
 * protected endpoint: the filter validates the token before this controller runs, which
 * means by the time we read the header the token is guaranteed valid. A caller can
 * therefore only retrieve the details of their own token.
 *
 * <p>This works identically in ISSUER and VALIDATE_ONLY services because it reads the
 * token claims only - no user store is consulted. An ISSUER service that wants to return
 * fuller details from its database can disable this
 * ({@code jwt.security.expose-user-info-endpoint=false}) and define its own endpoint
 * using the injected {@link JwtUtil}.
 */
@RestController
public class UserInfoController {

    private final JwtUtil jwtUtil;
    private final JwtSecurityProperties properties;

    public UserInfoController(JwtUtil jwtUtil, JwtSecurityProperties properties) {
        this.jwtUtil = jwtUtil;
        this.properties = properties;
    }

    @GetMapping("${jwt.security.user-info-path:/api/me}")
    public ResponseEntity<UserInfo> me(HttpServletRequest request) {
        final String authHeader = request.getHeader(properties.getHeader());
        final String prefix = properties.prefixWithSpace();

        // The endpoint is protected, so a valid token is normally present. Guard anyway.
        if (authHeader == null || !authHeader.startsWith(prefix)) {
            return ResponseEntity.status(401).build();
        }

        final String token = authHeader.substring(prefix.length());
        return ResponseEntity.ok(jwtUtil.extractUserInfo(token));
    }
}

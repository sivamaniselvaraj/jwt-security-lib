package com.octanovus.jwtsecurity.filter;

import com.octanovus.jwtsecurity.config.JwtSecurityProperties;
import com.octanovus.jwtsecurity.jwt.JwtUtil;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.lang.NonNull;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Intercepts every request exactly once, extracts a Bearer token from the
 * configured header, validates it, and - if valid - places an authenticated
 * principal into the SecurityContext so downstream authorization can run.
 *
 * <p>This filter supports two modes (see {@link JwtSecurityProperties.Mode}):
 * <ul>
 *   <li><b>ISSUER</b>: the token's subject is looked up via the application's
 *       {@link UserDetailsService}, and authorities come from that user record.</li>
 *   <li><b>VALIDATE_ONLY</b>: there is no user store; the token signature and expiry
 *       are verified and the principal/authorities are built straight from the token
 *       claims. Used by downstream resource services.</li>
 * </ul>
 *
 * <p>Requests without a token simply pass through unauthenticated; the security
 * configuration decides whether the target endpoint requires authentication.
 */
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtUtil jwtUtil;

    /** Null in VALIDATE_ONLY mode (no user store available). */
    @Nullable
    private final UserDetailsService userDetailsService;

    private final JwtSecurityProperties properties;

    public JwtAuthenticationFilter(JwtUtil jwtUtil,
                                   @Nullable UserDetailsService userDetailsService,
                                   JwtSecurityProperties properties) {
        this.jwtUtil = jwtUtil;
        this.userDetailsService = userDetailsService;
        this.properties = properties;
    }

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain) throws ServletException, IOException {

        final String authHeader = request.getHeader(properties.getHeader());
        final String prefix = properties.prefixWithSpace();

        if (authHeader == null || !authHeader.startsWith(prefix)) {
            filterChain.doFilter(request, response);
            return;
        }

        final String token = authHeader.substring(prefix.length());

        try {
            if (SecurityContextHolder.getContext().getAuthentication() == null) {
                if (properties.getMode() == JwtSecurityProperties.Mode.VALIDATE_ONLY) {
                    authenticateFromClaims(token, request);
                } else {
                    authenticateViaUserStore(token, request);
                }
            }
        } catch (JwtException | IllegalArgumentException ex) {
            // Malformed, expired, or tampered token - leave the context empty.
            SecurityContextHolder.clearContext();
        }

        filterChain.doFilter(request, response);
    }

    /** ISSUER mode: resolve the user from the application's user store. */
    private void authenticateViaUserStore(String token, HttpServletRequest request) {
        if (userDetailsService == null) {
            // Misconfiguration guard: ISSUER mode requires a UserDetailsService.
            return;
        }
        final String username = jwtUtil.extractUsername(token);
        if (username == null) {
            return;
        }
        UserDetails userDetails = userDetailsService.loadUserByUsername(username);
        if (jwtUtil.isTokenValid(token, userDetails)) {
            var authToken = new UsernamePasswordAuthenticationToken(
                    userDetails, null, userDetails.getAuthorities());
            authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
            SecurityContextHolder.getContext().setAuthentication(authToken);
        }
    }

    /** VALIDATE_ONLY mode: verify the token and build the principal from its claims. */
    private void authenticateFromClaims(String token, HttpServletRequest request) {
        if (!jwtUtil.isTokenValid(token)) {
            return;
        }
        final String username = jwtUtil.extractUsername(token);
        if (username == null) {
            return;
        }
        var authorities = jwtUtil.extractAuthorities(token);
        // Principal is the username string; credentials are null. Authorities come
        // from the token's roles claim, enabling @PreAuthorize("hasRole(...)") here too.
        var authToken = new UsernamePasswordAuthenticationToken(username, null, authorities);
        authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
        SecurityContextHolder.getContext().setAuthentication(authToken);
    }
}

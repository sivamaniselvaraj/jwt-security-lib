package com.octanovus.jwtsecurity.jwt;

import com.octanovus.jwtsecurity.config.JwtSecurityProperties;
import com.octanovus.jwtsecurity.web.dto.UserInfo;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Central utility for creating, parsing, and validating JSON Web Tokens.
 *
 * <p>This is the main entry point a consuming application interacts with directly
 * when it needs to issue or inspect tokens. It is registered as a bean by the
 * library's auto-configuration, so applications can simply inject it.
 */
public class JwtUtil {

    private final SecretKey signingKey;
    private final long expirationMs;

    public JwtUtil(JwtSecurityProperties properties) {
        if (properties.getSecret() == null || properties.getSecret().isBlank()) {
            throw new IllegalStateException(
                    "jwt.security.secret must be set (Base64-encoded, >= 256 bits).");
        }
        byte[] keyBytes = Decoders.BASE64.decode(properties.getSecret());
        this.signingKey = Keys.hmacShaKeyFor(keyBytes);
        this.expirationMs = properties.getExpirationMs();
    }

    /** Lifetime applied to newly generated tokens, in milliseconds. */
    public long getExpirationMs() {
        return expirationMs;
    }

    /**
     * Generate a signed token for the given user, embedding their authorities as a
     * comma-separated {@code roles} claim so authorization needs no datastore lookup.
     */
    public String generateToken(UserDetails userDetails) {
        Map<String, Object> claims = new HashMap<>();
        String roles = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(","));
        claims.put("roles", roles);
        return buildToken(claims, userDetails.getUsername());
    }

    /** Generate a token with arbitrary extra claims. */
    public String generateToken(String subject, Map<String, Object> extraClaims) {
        return buildToken(extraClaims == null ? new HashMap<>() : extraClaims, subject);
    }

    private String buildToken(Map<String, Object> claims, String subject) {
        long now = System.currentTimeMillis();
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(subject)
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + expirationMs))
                .signWith(signingKey, SignatureAlgorithm.HS256)
                .compact();
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    public String extractRoles(String token) {
        return extractClaim(token, claims -> claims.get("roles", String.class));
    }

    public <T> T extractClaim(String token, Function<Claims, T> resolver) {
        return resolver.apply(extractAllClaims(token));
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(signingKey)
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    /**
     * A token is valid when its subject matches the user and it has not expired.
     * Signature failures throw before reaching here and are handled by the filter.
     */
    public boolean isTokenValid(String token, UserDetails userDetails) {
        final String username = extractUsername(token);
        return username.equals(userDetails.getUsername()) && !isTokenExpired(token);
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    /**
     * Validate a token without a UserDetails lookup, for VALIDATE_ONLY services that
     * have no user store. Parsing the claims verifies the signature (a bad signature
     * throws); this additionally checks expiry. Returns false on any parse failure.
     */
    public boolean isTokenValid(String token) {
        try {
            return !isTokenExpired(token);
        } catch (io.jsonwebtoken.JwtException | IllegalArgumentException ex) {
            return false;
        }
    }

    /**
     * Build Spring authorities directly from the token's {@code roles} claim, used in
     * VALIDATE_ONLY mode where roles come from the token rather than a database.
     * The roles claim is the comma-separated authority list written by
     * {@link #generateToken(UserDetails)} (already including any ROLE_ prefix).
     */
    public List<GrantedAuthority> extractAuthorities(String token) {
        String roles = extractRoles(token);
        if (roles == null || roles.isBlank()) {
            return new ArrayList<>();
        }
        return Arrays.stream(roles.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toList());
    }

    /**
     * Decode the token into a structured {@link UserInfo} (subject, roles, issued-at,
     * expiry). Parsing verifies the signature; a tampered or malformed token throws.
     * Works the same in ISSUER and VALIDATE_ONLY services since it reads only claims.
     */
    public UserInfo extractUserInfo(String token) {
        Claims claims = extractAllClaims(token);
        String username = claims.getSubject();

        String roles = claims.get("roles", String.class);
        List<String> roleList = (roles == null || roles.isBlank())
                ? List.of()
                : Arrays.stream(roles.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toList());

//        Instant issuedAt = claims.getIssuedAt() != null ? claims.getIssuedAt().toInstant() : null;
//        Instant expiresAt = claims.getExpiration() != null ? claims.getExpiration().toInstant() : null;

        return new UserInfo(username, roleList);
    }
}

package com.octanovus.jwtsecurity.web.dto;


import java.time.Instant;
import java.util.List;

/**
 * The user details carried by a JWT, returned by the user-info ("who am I") endpoint.
 *
 * <p>All fields come from the token's claims, so this is identical whether the service
 * is an ISSUER or a VALIDATE_ONLY resource service - no database lookup is involved.
 *
 * @param username  the token subject (the authenticated user's username)
 * @param roles     the authorities from the token's {@code roles} claim (with ROLE_ prefix)
 * @param issuedAt  when the token was issued, or null if the claim is absent
 * @param expiresAt when the token expires, or null if the claim is absent
 */
public record UserInfo(
        String username,
        List<String> roles
//        Instant issuedAt,
//        Instant expiresAt
        ) {
}
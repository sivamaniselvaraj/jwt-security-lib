# Two modes: issuer and validate-only

This library can run in either of two modes, set by `jwt.security.mode`. This supports the common architecture of **one auth service that issues tokens** and **many resource services that only validate them**.

```
                   shares APP_JWT_SECRET
   ┌───────────────────────┬───────────────────────┬─────────────────────┐
   ▼                       ▼                       ▼                     ▼
┌─────────────┐     ┌──────────────┐      ┌──────────────┐     ┌──────────────┐
│ Auth service │     │ Orders svc    │      │ Billing svc   │     │ Reports svc   │
│ mode=ISSUER  │     │ VALIDATE_ONLY │      │ VALIDATE_ONLY │     │ VALIDATE_ONLY │
│ has user DB  │     │ no user DB    │      │ no user DB    │     │ no user DB    │
│ /auth/login  │     │ verifies token│      │ verifies token│     │ verifies token│
│ SIGNS tokens │     │ from claims   │      │ from claims   │     │ from claims   │
└─────────────┘     └──────────────┘      └──────────────┘     └──────────────┘
   issues JWT ───────────► every other service trusts it because the secret matches
```

## ISSUER mode (default)

The authentication service. Set nothing, or `jwt.security.mode=ISSUER`.

- Requires a `UserDetailsService` bean (loads users, e.g. from a database).
- Registers: `PasswordEncoder`, `AuthenticationManager`, `DaoAuthenticationProvider`, and the `/api/auth/login` endpoint.
- Verifies credentials and **signs** tokens; also validates incoming tokens.

```properties
jwt.security.mode=ISSUER          # or omit - ISSUER is the default
jwt.security.secret=${APP_JWT_SECRET}
```

## VALIDATE_ONLY mode

Every downstream resource service. Set `jwt.security.mode=VALIDATE_ONLY`.

- **No** user store, password encoder, authentication manager, or login endpoint.
- The filter verifies the token's signature and expiry, then builds the principal and authorities **directly from the token claims** - so `@PreAuthorize("hasRole('ADMIN')")` works with no database.
- The only required property is the shared secret.

```properties
jwt.security.mode=VALIDATE_ONLY
jwt.security.secret=${APP_JWT_SECRET}
```

That's the entire configuration for a resource service - add the starter dependency, set those two properties, and all endpoints are protected.

## The shared secret ("global" across services)

Rather than a Java static field (which can't vary per environment, risks being logged, and is hard to rotate), the secret lives in **one global place per deployment: the `APP_JWT_SECRET` environment variable**, read identically by every service.

```bash
# set once in your environment / orchestrator / secrets manager
export APP_JWT_SECRET=$(openssl rand -base64 48)
```

A service accepts a token only if its secret matches the one that signed it. This was verified in testing: a token signed with a different secret is rejected, and a token whose roles claim is tampered with fails signature validation (no privilege escalation).

## When to prefer RS256 over the shared secret

A shared HMAC secret means every resource service holds the **signing** key - any one of them could mint tokens. If that blast radius is a concern, switch to asymmetric RS256: the issuer holds a private key and signs; resource services hold only the **public** key and can verify but never sign. The structure here (issuer vs validate-only) maps directly onto that change - the swap is in `JwtUtil` (key type and `SignatureAlgorithm`) plus giving validate-only services the public key instead of the secret. Ask if you want this variant.

## Overriding per service

As in single-service mode, any bean can be overridden by defining your own (`@ConditionalOnMissingBean`). A validate-only service that wants different URL rules just defines its own `SecurityFilterChain`.

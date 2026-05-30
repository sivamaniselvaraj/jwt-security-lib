# JWT Security Starter

A reusable Spring Boot **starter** that adds JWT authentication and authorization to any REST application. Add the jar, set a secret, provide a `UserDetailsService`, and every endpoint is protected — with a built-in login endpoint that receives user credentials as the request body.

Because it's a starter, it auto-configures itself when present on the classpath, and **every bean it provides can be overridden** by the consuming app (`@ConditionalOnMissingBean`). Define your own `UserDetailsService`, `SecurityFilterChain`, or login controller and the library steps aside for that piece while keeping the rest.

## 1. Build & install the library

A real Maven build was **not** possible in the environment where this was generated (Maven Central was network-blocked), so run this once on your machine to compile, test, and install it into your local `~/.m2` repository:

```bash
cd jwt-security-lib
mvn clean install
```

This produces `jwt-security-starter-1.0.0.jar` and installs it locally so other projects can depend on it. (If you use a shared Nexus/Artifactory or GitHub Packages, run `mvn deploy` with the appropriate `distributionManagement` instead.)

## 2. Add it to a consuming application

```xml
<dependency>
    <groupId>com.example</groupId>
    <artifactId>jwt-security-starter</artifactId>
    <version>1.0.0</version>
</dependency>
```

The consuming app also needs the web + security starters (the library declares them `optional` so it doesn't force versions on you):

```xml
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-web</artifactId>
</dependency>
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-security</artifactId>
</dependency>
```

## 3. Configure

```properties
# REQUIRED: Base64 secret, >= 256 bits. Inject via env var in production.
jwt.security.secret=${APP_JWT_SECRET}

# Optional (defaults shown)
jwt.security.expiration-ms=3600000
jwt.security.header=Authorization
jwt.security.prefix=Bearer
jwt.security.public-paths=/api/auth/**
jwt.security.expose-login-endpoint=true
jwt.security.login-path=/api/auth/login
```

## 4. Provide a UserDetailsService (the one required bean)

The library deliberately ships **no** user store — that belongs to your app. Point it at your database:

```java
@Service
public class MyUserDetailsService implements UserDetailsService {

    private final UserRepository repo;

    public MyUserDetailsService(UserRepository repo) {
        this.repo = repo;
    }

    @Override
    public UserDetails loadUserByUsername(String username) {
        MyUser u = repo.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException(username));
        return User.withUsername(u.getUsername())
                .password(u.getPasswordHash())              // already BCrypt-encoded
                .authorities(u.getRoles().stream()
                        .map(r -> "ROLE_" + r)              // ROLE_ prefix matters for hasRole()
                        .toArray(String[]::new))
                .build();
    }
}
```

That's all the wiring needed. The library supplies `JwtUtil`, the authentication filter, the stateless `SecurityFilterChain`, the `AuthenticationManager`, a `BCryptPasswordEncoder`, JSON 401/403 handlers, and (optionally) the login endpoint.

## 5. Use it

```bash
# Authenticate — credentials in the request body
curl -X POST http://localhost:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"secret"}'
# → {"accessToken":"eyJhbGci...","tokenType":"Bearer","expiresInMs":3600000}

# Call a protected endpoint
curl http://localhost:8080/api/whatever -H "Authorization: Bearer <token>"
```

Protect individual endpoints by role in your own controllers — method security is enabled by the starter:

```java
@GetMapping("/api/admin/report")
@PreAuthorize("hasRole('ADMIN')")
public Report report() { ... }
```

Need the token elsewhere in your code? Inject `JwtUtil` and call `generateToken(...)` / `extractUsername(...)`.

## Overriding library behavior

| To override... | Define your own bean of type... |
|----------------|----------------------------------|
| User loading | `UserDetailsService` (required anyway) |
| Whole security chain / custom URL rules | `SecurityFilterChain` |
| Password hashing | `PasswordEncoder` |
| 401 / 403 responses | `AuthenticationEntryPoint` / `AccessDeniedHandler` |
| Login flow | set `jwt.security.expose-login-endpoint=false`, write your own controller using injected `JwtUtil` |

## What's inside

```
com.example.jwtsecurity
├── autoconfigure/JwtSecurityAutoConfiguration   ← registers all beans (conditional)
├── config/JwtSecurityProperties                 ← jwt.security.* binding
├── jwt/JwtUtil                                  ← token create / parse / validate
├── filter/JwtAuthenticationFilter               ← per-request authentication
├── exception/JwtAuthenticationEntryPoint        ← JSON 401
├── exception/JwtAccessDeniedHandler             ← JSON 403
└── web/
    ├── AuthController        ← optional built-in login endpoint
    ├── AuthRequest / AuthResponse
    └── JwtExceptionHandler   ← clean JSON for bad credentials / validation
```

Registered as an auto-configuration via
`META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`.

## Verification status

- All source files pass `javac` syntax checking with zero errors.
- The JWT algorithm (HS256 signing, roles-claim round-trip, tamper rejection, expiry detection) was verified with an equivalent JDK-only implementation.
- A full `mvn install` and runtime auto-configuration test could **not** be run in the generation environment because Maven Central was network-blocked. Run `mvn clean install` locally to complete that verification — see step 1.

## Security notes

- Secret must be **≥ 256 bits** for HS256; supply via environment variable, never commit it.
- Tokens are **stateless**; for logout/revocation before expiry add a refresh-token flow or a server-side denylist.
- CSRF is disabled because the API is token-based and stateless (no cookies).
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

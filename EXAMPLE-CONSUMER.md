# Minimal consuming application

A complete example of an app that uses the starter. Three files plus config.

## pom.xml (excerpt)
```xml
<dependencies>
    <dependency>
        <groupId>com.example</groupId>
        <artifactId>jwt-security-starter</artifactId>
        <version>1.0.0</version>
    </dependency>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-security</artifactId>
    </dependency>
</dependencies>
```

## Application.java
```java
@SpringBootApplication
public class Application {
    public static void main(String[] args) {
        SpringApplication.run(Application.class, args);
    }
}
```

## DemoUserDetailsService.java — the only required bean
```java
@Service
public class DemoUserDetailsService implements UserDetailsService {

    private final PasswordEncoder encoder;
    private final Map<String, UserDetails> users = new HashMap<>();

    public DemoUserDetailsService(PasswordEncoder encoder) {  // encoder bean comes from the starter
        this.encoder = encoder;
        users.put("alice", User.withUsername("alice")
                .password(encoder.encode("secret"))
                .roles("USER").build());
        users.put("boss", User.withUsername("boss")
                .password(encoder.encode("secret"))
                .roles("ADMIN", "USER").build());
    }

    @Override
    public UserDetails loadUserByUsername(String username) {
        UserDetails u = users.get(username);
        if (u == null) throw new UsernameNotFoundException(username);
        return u;
    }
}
```

## HelloController.java — protected endpoints
```java
@RestController
@RequestMapping("/api")
public class HelloController {

    @GetMapping("/hello")
    public Map<String, Object> hello(@AuthenticationPrincipal UserDetails user) {
        return Map.of("message", "hi " + user.getUsername());
    }

    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, String> admin() {
        return Map.of("secret", "admin only");
    }
}
```

## application.properties
```properties
jwt.security.secret=${APP_JWT_SECRET}
```

## VALIDATE_ONLY mode

Every downstream resource service. Set `jwt.security.mode=VALIDATE_ONLY`.

- **No** user store, password encoder, authentication manager, or login endpoint.
- The filter verifies the token's signature and expiry, then builds the principal and authorities **directly from the token claims** - so `@PreAuthorize("hasRole('ADMIN')")` works with no database.
- The only required property is the shared secret.

## Run
```bash
export APP_JWT_SECRET=$(openssl rand -base64 48)
mvn spring-boot:run

# login (credentials in body) -> token
curl -X POST localhost:8080/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"boss","password":"secret"}'

# use token
curl localhost:8080/api/admin -H "Authorization: Bearer <token>"


```

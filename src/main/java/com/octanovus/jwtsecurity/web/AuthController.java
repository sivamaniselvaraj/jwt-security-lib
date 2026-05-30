package com.octanovus.jwtsecurity.web;

import com.octanovus.jwtsecurity.jwt.JwtUtil;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Optional login endpoint provided by the library. Receives credentials as the
 * request body, verifies them through the {@link AuthenticationManager}, and
 * returns a signed JWT.
 *
 * <p>The mapping path is bound from {@code jwt.security.login-path}. This controller
 * is only registered when {@code jwt.security.expose-login-endpoint=true} (the default).
 * An application that wants its own login flow can disable it and define its own.
 */
@RestController
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final JwtUtil jwtUtil;

    public AuthController(AuthenticationManager authenticationManager, JwtUtil jwtUtil) {
        this.authenticationManager = authenticationManager;
        this.jwtUtil = jwtUtil;
    }

    @PostMapping("${jwt.security.login-path:/api/auth/login}")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody AuthRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()));

        UserDetails userDetails = (UserDetails) authentication.getPrincipal();
        String token = jwtUtil.generateToken(userDetails);

        return ResponseEntity.ok(new AuthResponse(token, jwtUtil.getExpirationMs()));
    }
}

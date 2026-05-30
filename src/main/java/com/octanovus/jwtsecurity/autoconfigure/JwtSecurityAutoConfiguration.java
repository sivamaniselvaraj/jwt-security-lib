package com.octanovus.jwtsecurity.autoconfigure;

import com.octanovus.jwtsecurity.config.JwtSecurityProperties;
import com.octanovus.jwtsecurity.exception.JwtAccessDeniedHandler;
import com.octanovus.jwtsecurity.exception.JwtAuthenticationEntryPoint;
import com.octanovus.jwtsecurity.filter.JwtAuthenticationFilter;
import com.octanovus.jwtsecurity.jwt.JwtUtil;
import com.octanovus.jwtsecurity.web.AuthController;
import com.octanovus.jwtsecurity.web.JwtExceptionHandler;
import com.octanovus.jwtsecurity.web.UserInfoController;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import java.lang.reflect.Array;

/**
 * Auto-configuration for the JWT security library.
 *
 * <p>The library operates in one of two modes, selected by {@code jwt.security.mode}:
 *
 * <ul>
 *   <li><b>ISSUER</b> (default) - the authentication service. Requires a
 *       {@link UserDetailsService} bean and exposes a login endpoint; it verifies
 *       credentials, signs tokens, and also validates incoming ones. Beans for the
 *       authentication manager, password encoder, and login endpoint are registered.</li>
 *   <li><b>VALIDATE_ONLY</b> - a downstream resource service. Registers only what is
 *       needed to verify incoming tokens and authorize from their claims: the
 *       {@link JwtUtil}, the filter, the security chain, and the error handlers.
 *       No user store, password encoder, authentication manager, or login endpoint.</li>
 * </ul>
 *
 * <p>Beans common to both modes live on this class. Issuer-only beans live in the
 * nested {@link IssuerConfiguration}, gated by {@code jwt.security.mode=ISSUER}
 * (which is also the default when the property is absent).
 *
 * <p>Every bean is conditional on the application not already defining its own, so any
 * single piece can be overridden.
 */
@AutoConfiguration
@ConditionalOnClass({SecurityFilterChain.class, JwtUtil.class})
@EnableConfigurationProperties(JwtSecurityProperties.class)
@EnableMethodSecurity   // enables @PreAuthorize / @PostAuthorize in the consuming app
public class JwtSecurityAutoConfiguration {

    // ---- Beans common to BOTH modes ----

    @Bean
    @ConditionalOnMissingBean
    public JwtUtil jwtUtil(JwtSecurityProperties properties) {
        return new JwtUtil(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public AuthenticationEntryPoint jwtAuthenticationEntryPoint() {
        return new JwtAuthenticationEntryPoint();
    }

    @Bean
    @ConditionalOnMissingBean
    public AccessDeniedHandler jwtAccessDeniedHandler() {
        return new JwtAccessDeniedHandler();
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtExceptionHandler jwtExceptionHandler() {
        return new JwtExceptionHandler();
    }

    /**
     * The per-request JWT filter. The UserDetailsService is resolved via an
     * ObjectProvider so it is optional: present in ISSUER mode, absent in
     * VALIDATE_ONLY mode (where authorities are read from the token claims).
     */
    @Bean
    @ConditionalOnMissingBean
    public JwtAuthenticationFilter jwtAuthenticationFilter(JwtUtil jwtUtil,
                                                           ObjectProvider<UserDetailsService> userDetailsService,
                                                           JwtSecurityProperties properties) {
        return new JwtAuthenticationFilter(jwtUtil, userDetailsService.getIfAvailable(), properties);
    }

    /**
     * Default stateless filter chain. An application can replace the entire chain by
     * defining its own {@link SecurityFilterChain} bean - this one will then back off.
     */
    @Bean
    @ConditionalOnMissingBean
    public SecurityFilterChain jwtSecurityFilterChain(HttpSecurity http,
                                                      JwtAuthenticationFilter jwtAuthenticationFilter,
                                                      AuthenticationEntryPoint authenticationEntryPoint,
                                                      AccessDeniedHandler accessDeniedHandler,
                                                      JwtSecurityProperties properties) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(properties.getPublicPaths().toArray(String[]::new)).permitAll()
                        //.requestMatchers("/**", "/api/v1/*", "/api/v1/swagger-ui/*", "/api/v1/auth/login", "/api/v1/orders").permitAll()
                        .anyRequest().authenticated())
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    // ---- Beans only registered in ISSUER mode ----

    /**
     * Issuer-only beans: the password encoder, authentication provider/manager, and the
     * built-in login endpoint. Active when jwt.security.mode is ISSUER or unset (default).
     * In VALIDATE_ONLY mode none of these load, so the service needs no user store.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "jwt.security", name = "mode",
            havingValue = "ISSUER", matchIfMissing = true)
    static class IssuerConfiguration {

        @Bean
        @ConditionalOnMissingBean
        public PasswordEncoder passwordEncoder() {
            return new BCryptPasswordEncoder();
        }

//        @Bean
//        @ConditionalOnMissingBean
//        public DaoAuthenticationProvider jwtAuthenticationProvider(UserDetailsService userDetailsService,
//                                                                   PasswordEncoder passwordEncoder) {
//            DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
//            provider.setUserDetailsService(userDetailsService);
//            provider.setPasswordEncoder(passwordEncoder);
//            return provider;
//        }

        @Bean
        @ConditionalOnMissingBean
        public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
            return config.getAuthenticationManager();
        }

        /** The built-in login endpoint. Disable via jwt.security.expose-login-endpoint=false. */
        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "jwt.security", name = "expose-login-endpoint",
                havingValue = "true", matchIfMissing = true)
        public AuthController jwtAuthController(AuthenticationManager authenticationManager, JwtUtil jwtUtil) {
            return new AuthController(authenticationManager, jwtUtil);
        }
    }

    /**
     * The user-info ("who am I") endpoint, available in both modes. Returns the
     * details decoded from the caller's token. Disable via
     * {@code jwt.security.expose-user-info-endpoint=false}.
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "jwt.security", name = "expose-user-info-endpoint",
            havingValue = "true", matchIfMissing = true)
    public UserInfoController jwtUserInfoController(JwtUtil jwtUtil, JwtSecurityProperties properties) {
        return new UserInfoController(jwtUtil, properties);
    }
}

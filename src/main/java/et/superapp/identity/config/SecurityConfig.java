package et.superapp.identity.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/health", "/health/**", "/live", "/ready").permitAll()
                        .requestMatchers(
                                "/v1/auth/otp",
                                "/v1/auth/otp/verify",
                                "/v1/auth/register",
                                "/v1/auth/token",
                                "/v1/auth/refresh",
                                "/v1/auth/pin/reset")
                        .permitAll()
                        .anyRequest().authenticated());
        return http.build();
    }
}

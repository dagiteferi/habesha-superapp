package et.superapp.identity.config;

import et.superapp.identity.adapter.in.web.ApiErrorResponse;
import et.superapp.identity.adapter.in.web.RequestIdFilter;
import et.superapp.identity.adapter.in.web.TokenAuthenticationFilter;
import et.superapp.identity.domain.exception.ErrorCode;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import tools.jackson.databind.json.JsonMapper;

@Configuration
public class SecurityConfig {

    private final JsonMapper mapper = JsonMapper.builder().build();

    @Bean
    @Qualifier("keycloakJwtDecoder")
    @ConditionalOnExpression("'${identity.jwt.jwks-url:}'.length() > 0 || '${identity.jwt.staff-jwks-url:}'.length() > 0")
    JwtDecoder keycloakJwtDecoder(IdentityProperties properties) {
        Map<String, String> issuers = new LinkedHashMap<>();
        if (properties.jwt().jwksUrl() != null && !properties.jwt().jwksUrl().isBlank()) {
            issuers.put(properties.jwt().issuer(), properties.jwt().jwksUrl());
        }
        String staffJwks = properties.jwt().staffJwksUrl();
        if (staffJwks != null && !staffJwks.isBlank()) {
            issuers.put(properties.jwt().staffIssuer(), staffJwks);
        } else if (properties.keycloak() != null
                && properties.keycloak().enabled()
                && properties.keycloak().baseUrl() != null
                && !properties.keycloak().baseUrl().isBlank()) {
            issuers.put(
                    properties.jwt().staffIssuer(),
                    properties.keycloak().baseUrl()
                            + "/realms/" + properties.keycloak().staffRealm()
                            + "/protocol/openid-connect/certs");
        }
        return new MultiIssuerJwtDecoder(issuers);
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, TokenAuthenticationFilter tokenFilter)
            throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(eh -> eh
                        .authenticationEntryPoint((req, res, ex) -> {
                            res.setStatus(HttpStatus.UNAUTHORIZED.value());
                            res.setContentType(MediaType.APPLICATION_JSON_VALUE);
                            String requestId = String.valueOf(req.getAttribute(RequestIdFilter.ATTR));
                            res.getWriter().write(mapper.writeValueAsString(ApiErrorResponse.of(
                                    ErrorCode.AUTHENTICATION_REQUIRED.name(),
                                    ErrorCode.AUTHENTICATION_REQUIRED.defaultMessage(),
                                    List.of(), requestId, req.getRequestURI())));
                        })
                        .accessDeniedHandler((req, res, ex) -> {
                            res.setStatus(HttpStatus.FORBIDDEN.value());
                            res.setContentType(MediaType.APPLICATION_JSON_VALUE);
                            String requestId = String.valueOf(req.getAttribute(RequestIdFilter.ATTR));
                            res.getWriter().write(mapper.writeValueAsString(ApiErrorResponse.of(
                                    ErrorCode.FORBIDDEN.name(),
                                    ErrorCode.FORBIDDEN.defaultMessage(),
                                    List.of(), requestId, req.getRequestURI())));
                        }))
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
                        .requestMatchers("/v1/users/**").hasRole("SERVICE")
                        .requestMatchers("/v1/staff/users").hasAuthority("PERM_USER:CREATE")
                        .requestMatchers("/v1/staff/users/*/roles").hasAuthority("PERM_USER:ASSIGN")
                        .anyRequest().authenticated())
                .addFilterBefore(tokenFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}

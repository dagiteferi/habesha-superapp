package et.superapp.identity.adapter.in.web;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.SignedJWT;
import et.superapp.identity.application.port.out.SessionStorePort;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.application.port.out.UserStorePort;
import et.superapp.identity.config.IdentityProperties;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.UserAccount;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.text.ParseException;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.json.JsonMapper;

/**
 * Verifies Bearer tokens inside the service (signature, expiry, issuer, audience, and revocation).
 * Rejects revoked sessions and users with a notBefore timestamp >= token iat.
 * Uses JWKS/OAuth2 JwtDecoder for Keycloak tokens when configured, and TokenIssuerPort for
 * Identity-issued tokens in dev/test mode.
 */
@Component
public class TokenAuthenticationFilter extends OncePerRequestFilter {

    private final TokenIssuerPort tokenIssuer;
    private final SessionStorePort sessionStore;
    private final UserStorePort userStore;
    private final IdentityProperties properties;
    private final JwtDecoder jwksDecoder;
    private final JsonMapper mapper = JsonMapper.builder().build();

    public TokenAuthenticationFilter(
            TokenIssuerPort tokenIssuer,
            SessionStorePort sessionStore,
            UserStorePort userStore,
            IdentityProperties properties,
            @Qualifier("keycloakJwtDecoder") @org.springframework.beans.factory.annotation.Autowired(required = false)
            JwtDecoder jwksDecoder) {
        this.tokenIssuer = tokenIssuer;
        this.sessionStore = sessionStore;
        this.userStore = userStore;
        this.properties = properties;
        this.jwksDecoder = jwksDecoder;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }
        String token = header.substring(7).trim();
        if (token.isEmpty()) {
            writeUnauthorized(request, response);
            return;
        }

        try {
            AuthenticatedPrincipal principal = verifyAndBuildPrincipal(token);
            var authorities = new java.util.ArrayList<SimpleGrantedAuthority>();
            if (principal.roles() != null) {
                principal.roles().forEach(r -> authorities.add(new SimpleGrantedAuthority("ROLE_" + r)));
            }
            if (principal.permissions() != null) {
                principal.permissions().forEach(p -> authorities.add(new SimpleGrantedAuthority("PERM_" + p)));
            }
            if (principal.isService()) {
                authorities.add(new SimpleGrantedAuthority("ROLE_SERVICE"));
            }
            var auth = new UsernamePasswordAuthenticationToken(principal, null, authorities);
            SecurityContextHolder.getContext().setAuthentication(auth);
            filterChain.doFilter(request, response);
        } catch (IdentityException | JwtException | IllegalArgumentException ex) {
            SecurityContextHolder.clearContext();
            writeUnauthorized(request, response);
        }
    }

    private AuthenticatedPrincipal verifyAndBuildPrincipal(String token) {
        if (jwksDecoder != null) {
            if (isIdentityInternalToken(token)) {
                TokenIssuerPort.VerifiedClaims claims = tokenIssuer.verifyToken(token);
                // When Keycloak is enabled, HS256 internal tokens are accepted ONLY for USSD sessions.
                // Step-up tokens and HS256 "access" tokens are strictly refused as Bearer access tokens.
                if (!"ussd_access".equals(claims.tokenType())) {
                    throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
                }
                UUID userId = parseUuid(claims.subject());
                if (sessionStore.isTokenRevoked(userId, claims.sessionId(), claims.issuedAt())) {
                    throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
                }
                return new AuthenticatedPrincipal(
                        userId, claims.partyId(), claims.sessionId(),
                        claims.kind() == null ? "customer" : claims.kind(),
                        claims.roles(), claims.permissions(), false);
            }

            Jwt jwt = jwksDecoder.decode(token);
            String iss = jwt.getIssuer() == null ? "" : jwt.getIssuer().toString();
            boolean validIssuer = iss.equals(properties.jwt().issuer())
                    || iss.equals(properties.jwt().staffIssuer());
            if (!validIssuer) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            List<String> aud = jwt.getAudience();
            if (aud == null || !aud.contains(properties.jwt().audience())) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            String typ = jwt.getClaimAsString("typ");
            if ("step_up".equals(typ)) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            String subject = jwt.getSubject();
            List<String> roles = jwt.getClaimAsStringList("roles");
            List<String> permissions = jwt.getClaimAsStringList("permissions");
            String kind = jwt.getClaimAsString("kind");
            boolean isService = "service".equals(kind) || (roles != null && roles.contains("service"));
            UUID userId = resolveUserId(subject, isService);
            UUID sid = parseUuid(jwt.getClaimAsString("sid"));
            UUID partyId = parseUuid(jwt.getClaimAsString("partyId"));
            if (sessionStore.isTokenRevoked(userId, sid, jwt.getIssuedAt())) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            return new AuthenticatedPrincipal(
                    userId, partyId, sid, kind == null ? "customer" : kind,
                    roles == null ? List.of() : roles,
                    permissions == null ? List.of() : permissions,
                    isService);
        }

        TokenIssuerPort.VerifiedClaims claims = tokenIssuer.verifyToken(token);
        if ("step_up".equals(claims.tokenType())) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        UUID userId = parseUuid(claims.subject());
        if (sessionStore.isTokenRevoked(userId, claims.sessionId(), claims.issuedAt())) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        boolean isService = "service".equals(claims.kind())
                || (claims.roles() != null && claims.roles().contains("service"));
        return new AuthenticatedPrincipal(
                userId, claims.partyId(), claims.sessionId(),
                claims.kind() == null ? "customer" : claims.kind(),
                claims.roles(), claims.permissions(), isService);
    }

    private boolean isIdentityInternalToken(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            return JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm())
                    && TokenIssuerPort.INTERNAL_KEY_ID.equals(jwt.getHeader().getKeyID());
        } catch (ParseException ex) {
            return false;
        }
    }

    private UUID resolveUserId(String subject, boolean isService) {
        if (subject == null || subject.isBlank()) {
            return null;
        }
        if (!isService) {
            var mapped = userStore.findUserByKeycloakSubject(subject).map(UserAccount::userId);
            if (mapped.isPresent()) {
                return mapped.get();
            }
        }
        return parseUuid(subject);
    }

    private UUID parseUuid(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        return UUID.fromString(raw);
    }

    private void writeUnauthorized(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        String requestId = String.valueOf(request.getAttribute(RequestIdFilter.ATTR));
        ApiErrorResponse error = ApiErrorResponse.of(
                ErrorCode.AUTHENTICATION_REQUIRED.name(),
                ErrorCode.AUTHENTICATION_REQUIRED.defaultMessage(),
                List.of(),
                requestId,
                request.getRequestURI());
        response.getWriter().write(mapper.writeValueAsString(error));
    }
}

package et.superapp.identity.adapter.out.provider.keycloak;

import et.superapp.identity.application.port.out.IdentityProviderPort;
import et.superapp.identity.config.IdentityProperties;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.Language;
import et.superapp.identity.domain.model.UserKind;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

/**
 * Keycloak 26 adapter implementing Admin REST API + OIDC token/refresh/logout calls.
 * Raw phone numbers, PINs, and tokens are never logged.
 */
@Component
@ConditionalOnProperty(name = "identity.keycloak.enabled", havingValue = "true", matchIfMissing = true)
public class KeycloakIdentityProviderAdapter implements IdentityProviderPort {

    private static final Logger log = LoggerFactory.getLogger(KeycloakIdentityProviderAdapter.class);
    private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE =
            new ParameterizedTypeReference<>() {};

    private final IdentityProperties.Keycloak config;
    private final RestClient restClient;
    private final Map<String, CachedAdminToken> cachedServiceTokens = new ConcurrentHashMap<>();

    public KeycloakIdentityProviderAdapter(IdentityProperties properties) {
        this.config = properties.keycloak();
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofMillis(Math.max(500, config.connectTimeoutMs())));
        requestFactory.setReadTimeout(Duration.ofMillis(Math.max(500, config.readTimeoutMs())));
        this.restClient = RestClient.builder()
                .baseUrl(config.baseUrl())
                .requestFactory(requestFactory)
                .build();
    }

    @Override
    public String createCustomer(UUID userId, String pin, Language language, UserKind kind) {
        Map<String, Object> attributes = new HashMap<>();
        attributes.put("kind", List.of(kind.name()));
        attributes.put("language", List.of(language.name()));
        attributes.put("permissions", List.of("PROFILE:READ", "DEVICE:MANAGE", "SESSION:MANAGE"));

        Map<String, Object> payload = new HashMap<>();
        payload.put("username", userId.toString());
        payload.put("enabled", true);
        payload.put("emailVerified", false);
        payload.put("attributes", attributes);
        payload.put("credentials", List.of(Map.of(
                "type", "password",
                "value", pin,
                "temporary", false)));

        String subjectId = createUserInRealm(config.customerRealm(), payload);
        assignRealmRoles(config.customerRealm(), subjectId, List.of(kind.name()));
        return subjectId;
    }

    @Override
    public TokenPair authenticateCustomer(UUID userId, String pin) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "password");
        form.add("client_id", config.customerClientId());
        if (config.customerClientSecret() != null && !config.customerClientSecret().isBlank()) {
            form.add("client_secret", config.customerClientSecret());
        }
        form.add("username", userId.toString());
        form.add("password", pin);

        return exchangeToken(config.customerRealm(), form);
    }

    @Override
    public TokenPair refreshCustomer(String externalRefreshToken) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "refresh_token");
        form.add("client_id", config.customerClientId());
        if (config.customerClientSecret() != null && !config.customerClientSecret().isBlank()) {
            form.add("client_secret", config.customerClientSecret());
        }
        form.add("refresh_token", externalRefreshToken);

        return exchangeToken(config.customerRealm(), form);
    }

    @Override
    public void revokeSession(String realm, String externalSessionId) {
        if (externalSessionId == null || externalSessionId.isBlank()) {
            return;
        }
        try {
            restClient.delete()
                    .uri("/admin/realms/{realm}/sessions/{sessionId}", realm, externalSessionId)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(realm))
                    .retrieve()
                    .toBodilessEntity();
        } catch (HttpClientErrorException.NotFound ignored) {
            // Session already expired/removed in Keycloak.
        } catch (ResourceAccessException ex) {
            log.warn("Keycloak unreachable while revoking session in realm={}", realm);
            throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Identity provider unavailable");
        }
    }

    @Override
    public void revokeAllUserSessions(String realm, String subjectId) {
        if (subjectId == null || subjectId.isBlank()) {
            return;
        }
        try {
            restClient.post()
                    .uri("/admin/realms/{realm}/users/{userId}/logout", realm, subjectId)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(realm))
                    .retrieve()
                    .toBodilessEntity();
        } catch (HttpClientErrorException.NotFound ignored) {
            // Already removed.
        } catch (ResourceAccessException ex) {
            log.warn("Keycloak unreachable while logging out user in realm={}", realm);
            throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Identity provider unavailable");
        }
    }

    @Override
    public void updateCustomerPin(String subjectId, String newPin) {
        try {
            restClient.put()
                    .uri("/admin/realms/{realm}/users/{userId}/reset-password", config.customerRealm(), subjectId)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(config.customerRealm()))
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of("type", "password", "value", newPin, "temporary", false))
                    .retrieve()
                    .toBodilessEntity();
        } catch (ResourceAccessException ex) {
            throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Identity provider unavailable");
        }
    }

    @Override
    public void updateUserAttributes(
            String realm, String subjectId, UUID partyRef, UserKind kind, List<String> permissions) {
        Map<String, Object> user = getUserRepresentation(realm, subjectId);
        Map<String, Object> attributes = copyAttributes(user);
        if (partyRef != null) {
            attributes.put("partyId", List.of(partyRef.toString()));
        }
        attributes.put("kind", List.of(kind.name()));
        if (permissions != null) {
            attributes.put("permissions", permissions);
        }
        user.put("attributes", attributes);
        putUserRepresentation(realm, subjectId, user);
    }

    @Override
    public void setUserEnabled(String realm, String subjectId, boolean enabled) {
        Map<String, Object> user = getUserRepresentation(realm, subjectId);
        user.put("enabled", enabled);
        putUserRepresentation(realm, subjectId, user);
    }

    @Override
    public String createStaffUser(UUID userId, String email, List<String> roles, List<String> permissions) {
        Map<String, Object> attributes = new HashMap<>();
        attributes.put("kind", List.of(UserKind.staff.name()));
        attributes.put("permissions", permissions);

        Map<String, Object> payload = new HashMap<>();
        payload.put("username", userId.toString());
        payload.put("email", email);
        payload.put("enabled", true);
        payload.put("emailVerified", false);
        payload.put("requiredActions", List.of("CONFIGURE_TOTP", "UPDATE_PASSWORD"));
        payload.put("attributes", attributes);

        String subjectId = createUserInRealm(config.staffRealm(), payload);
        assignRealmRoles(config.staffRealm(), subjectId, roles);
        return subjectId;
    }

    @Override
    public void updateStaffRoles(String subjectId, List<String> roles, List<String> permissions) {
        String realm = config.staffRealm();
        List<Map<String, Object>> currentRoles = restClient.get()
                .uri("/admin/realms/{realm}/users/{userId}/role-mappings/realm", realm, subjectId)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(realm))
                .retrieve()
                .body(new ParameterizedTypeReference<>() {});
        if (currentRoles != null && !currentRoles.isEmpty()) {
            List<Map<String, Object>> removable = currentRoles.stream()
                    .filter(r -> {
                        String name = String.valueOf(r.get("name"));
                        return !name.startsWith("default-roles-");
                    })
                    .toList();
            if (!removable.isEmpty()) {
                restClient.method(org.springframework.http.HttpMethod.DELETE)
                        .uri("/admin/realms/{realm}/users/{userId}/role-mappings/realm", realm, subjectId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(realm))
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(removable)
                        .retrieve()
                        .toBodilessEntity();
            }
        }
        assignRealmRoles(realm, subjectId, roles);
        updateUserAttributes(realm, subjectId, null, UserKind.staff, permissions);
    }

    private TokenPair exchangeToken(String realm, MultiValueMap<String, String> form) {
        try {
            Map<String, Object> body = restClient.post()
                    .uri("/realms/{realm}/protocol/openid-connect/token", realm)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .body(MAP_TYPE);
            if (body == null || !body.containsKey("access_token")) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            String accessToken = String.valueOf(body.get("access_token"));
            String refreshToken = body.get("refresh_token") == null ? null : String.valueOf(body.get("refresh_token"));
            int expiresIn = body.get("expires_in") instanceof Number n ? n.intValue() : 900;
            String sessionState = body.get("session_state") == null ? null : String.valueOf(body.get("session_state"));
            return new TokenPair(accessToken, refreshToken, expiresIn, sessionState);
        } catch (HttpClientErrorException ex) {
            if (ex.getStatusCode().value() == 400 || ex.getStatusCode().value() == 401) {
                log.debug("Keycloak token exchange rejected status={} reason={}",
                        ex.getStatusCode().value(), safeErrorSummary(ex.getResponseBodyAsString()));
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            if (ex.getStatusCode().value() == 429) {
                throw new IdentityException(ErrorCode.ACCOUNT_LOCKED);
            }
            log.warn("Keycloak token exchange failed with status={}", ex.getStatusCode().value());
            throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Identity provider unavailable");
        } catch (ResourceAccessException ex) {
            log.warn("Keycloak unreachable during token exchange");
            throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Identity provider unavailable");
        }
    }

    private String createUserInRealm(String realm, Map<String, Object> payload) {
        try {
            ResponseEntity<Void> response = restClient.post()
                    .uri("/admin/realms/{realm}/users", realm)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(realm))
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(payload)
                    .retrieve()
                    .toBodilessEntity();
            URI location = response.getHeaders().getLocation();
            if (location == null) {
                throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Keycloak did not return user ID");
            }
            String path = location.getPath();
            return path.substring(path.lastIndexOf('/') + 1);
        } catch (HttpClientErrorException.Conflict ex) {
            throw new IdentityException(ErrorCode.CONFLICT, "User already exists in identity provider");
        } catch (HttpClientErrorException ex) {
            HttpStatusCode status = ex.getStatusCode();
            log.warn("Keycloak user creation failed in realm={} status={}", realm, status.value());
            if (status.value() == 400) {
                throw new IdentityException(ErrorCode.VALIDATION_FAILED, "User violates identity provider policy");
            }
            throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Identity provider unavailable");
        } catch (ResourceAccessException ex) {
            throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Identity provider unavailable");
        }
    }

    private void assignRealmRoles(String realm, String subjectId, List<String> roleNames) {
        if (roleNames == null || roleNames.isEmpty()) {
            return;
        }
        List<Map<String, Object>> representations = roleNames.stream()
                .map(name -> restClient.get()
                        .uri("/admin/realms/{realm}/roles/{roleName}", realm, name)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(realm))
                        .retrieve()
                        .body(MAP_TYPE))
                .toList();
        restClient.post()
                .uri("/admin/realms/{realm}/users/{userId}/role-mappings/realm", realm, subjectId)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(realm))
                .contentType(MediaType.APPLICATION_JSON)
                .body(representations)
                .retrieve()
                .toBodilessEntity();
    }

    private Map<String, Object> getUserRepresentation(String realm, String subjectId) {
        Map<String, Object> user = restClient.get()
                .uri("/admin/realms/{realm}/users/{userId}", realm, subjectId)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(realm))
                .retrieve()
                .body(MAP_TYPE);
        if (user == null) {
            throw new IdentityException(ErrorCode.NOT_FOUND);
        }
        return new HashMap<>(user);
    }

    private void putUserRepresentation(String realm, String subjectId, Map<String, Object> user) {
        restClient.put()
                .uri("/admin/realms/{realm}/users/{userId}", realm, subjectId)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken(realm))
                .contentType(MediaType.APPLICATION_JSON)
                .body(user)
                .retrieve()
                .toBodilessEntity();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> copyAttributes(Map<String, Object> user) {
        Object raw = user.get("attributes");
        if (raw instanceof Map<?, ?> map) {
            return new HashMap<>((Map<String, Object>) map);
        }
        return new HashMap<>();
    }

    private synchronized String serviceToken(String realm) {
        CachedAdminToken current = this.cachedServiceTokens.get(realm);
        if (current != null && Instant.now().isBefore(current.expiresAt())) {
            return current.token();
        }
        boolean isStaff = realm.equals(config.staffRealm());
        String clientId = isStaff ? config.staffClientId() : config.customerClientId();
        String clientSecret = isStaff ? config.staffClientSecret() : config.customerClientSecret();

        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "client_credentials");
        form.add("client_id", clientId);
        if (clientSecret != null && !clientSecret.isBlank()) {
            form.add("client_secret", clientSecret);
        }

        try {
            Map<String, Object> body = restClient.post()
                    .uri("/realms/{realm}/protocol/openid-connect/token", realm)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .body(MAP_TYPE);
            if (body == null || !body.containsKey("access_token")) {
                throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Keycloak service account login failed");
            }
            String token = String.valueOf(body.get("access_token"));
            int expiresIn = body.get("expires_in") instanceof Number n ? n.intValue() : 60;
            this.cachedServiceTokens.put(
                    realm, new CachedAdminToken(token, Instant.now().plusSeconds(Math.max(10, expiresIn - 15))));
            return token;
        } catch (ResourceAccessException | HttpClientErrorException ex) {
            log.warn("Keycloak service account token acquisition failed realm={}", realm);
            throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "Identity provider unavailable");
        }
    }

    private String safeErrorSummary(String body) {
        if (body == null || body.isBlank()) {
            return "empty";
        }
        int idx = body.indexOf("error_description");
        if (idx >= 0) {
            return body.substring(idx, Math.min(body.length(), idx + 80)).replaceAll("[\\r\\n\"]", "");
        }
        return "client_error";
    }

    private record CachedAdminToken(String token, Instant expiresAt) {}
}

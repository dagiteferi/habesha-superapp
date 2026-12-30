package et.superapp.identity.adapter.out.provider.keycloak;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class KeycloakRealmConfigTest {

    private final JsonMapper mapper = JsonMapper.builder().build();

    @Test
    void customerRealmEnforcesSecurityControlsAndClaims() throws Exception {
        JsonNode realm = mapper.readTree(Files.readString(Path.of("keycloak/realm-superapp-customers.json")));

        assertThat(realm.path("realm").asString()).isEqualTo("superapp-customers");
        assertThat(realm.path("registrationAllowed").asBoolean()).isFalse();
        assertThat(realm.path("bruteForceProtected").asBoolean()).isTrue();
        assertThat(realm.path("failureFactor").asInt()).isEqualTo(5);
        assertThat(realm.path("waitIncrementSeconds").asInt()).isEqualTo(900);
        assertThat(realm.path("accessTokenLifespan").asInt()).isEqualTo(900);
        assertThat(realm.path("ssoSessionMaxLifespan").asInt()).isEqualTo(604800);
        assertThat(realm.path("revokeRefreshToken").asBoolean()).isTrue();
        assertThat(realm.path("refreshTokenMaxReuse").asInt()).isZero();
        assertThat(realm.path("passwordPolicy").asString()).contains("length(6)").contains("argon2");
        assertThat(realm.path("users").get(0).path("serviceAccountClientId").asString())
                .isEqualTo("identity-service");
        String customerRoles = realm.path("users").get(0).path("clientRoles").path("realm-management").toString();
        assertThat(customerRoles).contains("manage-users").doesNotContain("realm-admin");
        assertThat(realm.path("roles").path("realm").toString()).contains("\"service\"");
        assertThat(realm.path("clients").get(0).path("secret").asString())
                .isEqualTo("${env.KEYCLOAK_CUSTOMER_CLIENT_SECRET}");
        assertThat(realm.path("clients").get(1).path("clientId").asString()).isEqualTo("internal-service-client");
        assertThat(realm.path("clients").get(1).path("secret").asString())
                .isEqualTo("${env.KEYCLOAK_INTERNAL_CLIENT_SECRET}");
        assertThat(realm.path("clients").get(1).path("serviceAccountsEnabled").asBoolean()).isTrue();
        assertThat(realm.path("clients").get(1).path("directAccessGrantsEnabled").asBoolean()).isFalse();
        assertThat(realm.path("users").get(1).path("serviceAccountClientId").asString())
                .isEqualTo("internal-service-client");
        assertThat(realm.path("users").get(1).path("realmRoles").toString()).contains("\"service\"");
        assertThat(realm.toString()).doesNotContain("change-me");
    }

    @Test
    void staffRealmEnforcesTwelveCharPasswordAndTotp() throws Exception {
        JsonNode realm = mapper.readTree(Files.readString(Path.of("keycloak/realm-superapp-staff.json")));

        assertThat(realm.path("realm").asString()).isEqualTo("superapp-staff");
        assertThat(realm.path("registrationAllowed").asBoolean()).isFalse();
        assertThat(realm.path("bruteForceProtected").asBoolean()).isTrue();
        assertThat(realm.path("passwordPolicy").asString()).contains("length(12)").contains("argon2");
        assertThat(realm.path("otpPolicyType").asString()).isEqualTo("totp");
        assertThat(realm.path("clients").get(0).path("directAccessGrantsEnabled").asBoolean()).isFalse();
        assertThat(realm.path("clients").get(0).path("secret").asString())
                .isEqualTo("${env.KEYCLOAK_STAFF_CLIENT_SECRET}");
        assertThat(realm.path("users").get(0).path("serviceAccountClientId").asString())
                .isEqualTo("identity-service-staff");
        String staffRoles = realm.path("users").get(0).path("clientRoles").path("realm-management").toString();
        assertThat(staffRoles).contains("manage-users").doesNotContain("realm-admin");
        assertThat(realm.toString()).doesNotContain("change-me");
    }
}

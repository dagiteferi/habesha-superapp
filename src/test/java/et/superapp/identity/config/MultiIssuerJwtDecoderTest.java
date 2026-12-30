package et.superapp.identity.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;

class MultiIssuerJwtDecoderTest {

    @Test
    void rejectsUnknownIssuerAndMalformedTokens() throws Exception {
        MultiIssuerJwtDecoder decoder = new MultiIssuerJwtDecoder(Map.of(
                "https://kc.local/realms/superapp-customers",
                "https://kc.local/realms/superapp-customers/protocol/openid-connect/certs",
                "https://kc.local/realms/superapp-staff",
                "https://kc.local/realms/superapp-staff/protocol/openid-connect/certs"));

        assertThat(decoder.hasIssuer("https://kc.local/realms/superapp-customers")).isTrue();
        assertThat(decoder.hasIssuer("https://kc.local/realms/superapp-staff")).isTrue();
        assertThat(decoder.hasIssuer("https://evil.local/realms/other")).isFalse();

        SignedJWT wrongIss = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("identity-internal-hs256").build(),
                new JWTClaimsSet.Builder()
                        .issuer("https://evil.local/realms/other")
                        .expirationTime(Date.from(Instant.now().plusSeconds(60)))
                        .build());
        wrongIss.sign(new MACSigner(new byte[32]));

        assertThatThrownBy(() -> decoder.decode(wrongIss.serialize()))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("Untrusted");

        assertThatThrownBy(() -> decoder.decode("not-a-jwt"))
                .isInstanceOf(BadJwtException.class);
    }
}

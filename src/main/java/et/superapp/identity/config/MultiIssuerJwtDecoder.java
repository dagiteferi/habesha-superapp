package et.superapp.identity.config;

import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import java.util.Map;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * Dual-realm JwtDecoder that routes verification strictly by exact {@code iss} match
 * to the configured customer or staff Keycloak JWKS endpoint.
 * Unknown issuers are always rejected before verification.
 */
public final class MultiIssuerJwtDecoder implements JwtDecoder {

    private final Map<String, JwtDecoder> decodersByIssuer;

    public MultiIssuerJwtDecoder(Map<String, String> issuerToJwksUrl) {
        var map = new java.util.LinkedHashMap<String, JwtDecoder>();
        issuerToJwksUrl.forEach((issuer, jwksUrl) -> {
            if (issuer != null && !issuer.isBlank() && jwksUrl != null && !jwksUrl.isBlank()) {
                map.put(issuer, NimbusJwtDecoder.withJwkSetUri(jwksUrl).build());
            }
        });
        this.decodersByIssuer = Map.copyOf(map);
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        String issuer;
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            issuer = jwt.getJWTClaimsSet().getIssuer();
        } catch (ParseException ex) {
            throw new BadJwtException("Malformed JWT", ex);
        }
        if (issuer == null || !decodersByIssuer.containsKey(issuer)) {
            throw new BadJwtException("Untrusted token issuer");
        }
        return decodersByIssuer.get(issuer).decode(token);
    }

    public boolean hasIssuer(String issuer) {
        return issuer != null && decodersByIssuer.containsKey(issuer);
    }
}

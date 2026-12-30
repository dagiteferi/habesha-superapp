package et.superapp.identity.adapter.out.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.config.IdentityProperties;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.UserKind;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.ParseException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Component
public class LocalJwtTokenService implements TokenIssuerPort {

    private static final Set<String> LOCAL_LOGIN_PROFILES = Set.of("dev", "test");

    private final byte[] signingKey;
    private final String issuer;
    private final String audience;
    private final boolean localLoginAllowed;

    public LocalJwtTokenService(IdentityProperties properties, Environment environment) {
        String env = properties.environment() == null ? "dev" : properties.environment();
        String normalizedEnv = env.trim().toLowerCase(Locale.ROOT);
        boolean hasLocalProfile = Arrays.stream(environment.getActiveProfiles())
                .anyMatch(LOCAL_LOGIN_PROFILES::contains);
        this.localLoginAllowed = hasLocalProfile
                && !"prod".equals(normalizedEnv)
                && !"production".equals(normalizedEnv)
                && !"staging".equals(normalizedEnv)
                && !"stage".equals(normalizedEnv);
        String configured = properties.jwt().localSigningSecret();
        if (configured != null && !configured.isBlank()) {
            byte[] decoded;
            try {
                decoded = Base64.getDecoder().decode(configured);
            } catch (IllegalArgumentException ex) {
                decoded = configured.getBytes(StandardCharsets.UTF_8);
            }
            if (decoded.length < 32) {
                throw new IllegalStateException("JWT_LOCAL_SIGNING_SECRET must be at least 32 bytes");
            }
            this.signingKey = decoded;
        } else if (!this.localLoginAllowed) {
            throw new IllegalStateException(
                    "JWT_LOCAL_SIGNING_SECRET must be configured outside explicit 'dev'/'test' profiles");
        } else {
            byte[] ephemeral = new byte[32];
            new SecureRandom().nextBytes(ephemeral);
            this.signingKey = ephemeral;
        }
        this.issuer = properties.jwt().issuer();
        this.audience = properties.jwt().audience();
    }

    @Override
    public String issueAccessToken(
            UUID userId,
            UUID partyId,
            UserKind kind,
            List<String> roles,
            List<String> permissions,
            UUID sessionId,
            int ttlSeconds) {
        if (!localLoginAllowed) {
            throw new IllegalStateException(
                    "Local login access token signing is forbidden outside 'dev'/'test' profiles");
        }
        Instant now = Instant.now();
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .audience(audience)
                .subject(userId.toString())
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(ttlSeconds)))
                .claim("typ", "access")
                .claim("kind", kind.name())
                .claim("roles", roles)
                .claim("permissions", permissions)
                .claim("sid", sessionId.toString());
        if (partyId != null) {
            builder.claim("partyId", partyId.toString());
        }
        return sign(builder.build());
    }

    @Override
    public String issueStepUpToken(UUID userId, UUID sessionId, long amountSantim, String reference, int ttlSeconds) {
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .audience(audience)
                .subject(userId.toString())
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(ttlSeconds)))
                .claim("typ", "step_up")
                .claim("sid", sessionId.toString())
                .claim("amountSantim", amountSantim)
                .claim("reference", reference)
                .build();
        return sign(claims);
    }

    @Override
    public String issueUssdToken(UUID userId, UUID partyId, UUID sessionId, int ttlSeconds) {
        Instant now = Instant.now();
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .audience(audience)
                .subject(userId.toString())
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(ttlSeconds)))
                .claim("typ", "ussd_access")
                .claim("kind", UserKind.customer.name())
                .claim("channel", "ussd")
                .claim("roles", List.of("customer"))
                .claim("permissions", List.of("PROFILE:READ", "WALLET:TRANSACT"))
                .claim("sid", sessionId.toString());
        if (partyId != null) {
            builder.claim("partyId", partyId.toString());
        }
        return sign(builder.build());
    }

    @Override
    public VerifiedClaims verifyToken(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm())) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            if (!INTERNAL_KEY_ID.equals(jwt.getHeader().getKeyID())) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            JWSVerifier verifier = new MACVerifier(signingKey);
            if (!jwt.verify(verifier)) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            JWTClaimsSet c = jwt.getJWTClaimsSet();
            Instant now = Instant.now();
            Date exp = c.getExpirationTime();
            if (exp == null || !now.isBefore(exp.toInstant())) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            if (!issuer.equals(c.getIssuer())) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            if (c.getAudience() == null || !c.getAudience().contains(audience)) {
                throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
            }
            UUID sid = c.getStringClaim("sid") == null ? null : UUID.fromString(c.getStringClaim("sid"));
            UUID partyId = c.getStringClaim("partyId") == null ? null : UUID.fromString(c.getStringClaim("partyId"));
            List<String> roles = c.getStringListClaim("roles");
            List<String> perms = c.getStringListClaim("permissions");
            Long amount = c.getClaim("amountSantim") instanceof Number n ? n.longValue() : null;
            return new VerifiedClaims(
                    c.getSubject(),
                    c.getIssuer(),
                    c.getAudience(),
                    c.getStringClaim("typ"),
                    sid,
                    partyId,
                    c.getStringClaim("kind"),
                    roles == null ? List.of() : roles,
                    perms == null ? List.of() : perms,
                    c.getIssueTime() == null ? null : c.getIssueTime().toInstant(),
                    exp.toInstant(),
                    amount,
                    c.getStringClaim("reference"));
        } catch (ParseException | JOSEException | IllegalArgumentException ex) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
    }

    @Override
    public VerifiedClaims verifyStepUpToken(
            String token, UUID expectedUserId, long expectedAmountSantim, String expectedReference) {
        VerifiedClaims claims = verifyToken(token);
        if (!"step_up".equals(claims.tokenType())) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        if (expectedUserId == null || !expectedUserId.toString().equals(claims.subject())) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        if (claims.amountSantim() == null || claims.amountSantim() != expectedAmountSantim) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        if (expectedReference == null || !expectedReference.equals(claims.reference())) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        return claims;
    }

    public byte[] signingKeyBytes() {
        return signingKey.clone();
    }

    private String sign(JWTClaimsSet claims) {
        try {
            JWSSigner signer = new MACSigner(signingKey);
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                    .keyID(INTERNAL_KEY_ID)
                    .build();
            SignedJWT jwt = new SignedJWT(header, claims);
            jwt.sign(signer);
            return jwt.serialize();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Token signing failed", ex);
        }
    }
}

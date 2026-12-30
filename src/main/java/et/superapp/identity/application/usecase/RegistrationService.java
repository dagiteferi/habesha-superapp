package et.superapp.identity.application.usecase;

import et.superapp.identity.application.port.out.AuditLogPort;
import et.superapp.identity.application.port.out.CryptoPort;
import et.superapp.identity.application.port.out.IdentityProviderPort;
import et.superapp.identity.application.port.out.OtpStorePort;
import et.superapp.identity.application.port.out.OutboxPort;
import et.superapp.identity.application.port.out.SessionStorePort;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.application.port.out.UserStorePort;
import et.superapp.identity.domain.event.DeviceChangedEvent;
import et.superapp.identity.domain.event.UserRegisteredEvent;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.Language;
import et.superapp.identity.domain.model.OtpPurpose;
import et.superapp.identity.domain.model.UserAccount;
import et.superapp.identity.domain.model.UserDevice;
import et.superapp.identity.domain.model.UserKind;
import et.superapp.identity.domain.model.vo.DeviceKey;
import et.superapp.identity.domain.model.vo.Pin;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RegistrationService {

    private final OtpService otpService;
    private final UserStorePort userStore;
    private final SessionStorePort sessionStore;
    private final IdentityProviderPort idp;
    private final TokenIssuerPort tokenIssuer;
    private final CryptoPort crypto;
    private final OutboxPort outbox;
    private final AuditLogPort audit;
    private final UUID tenantId;
    private final String customerRealm;
    private final int accessTtlSeconds;
    private final int refreshTtlSeconds;

    private final boolean keycloakEnabled;

    public RegistrationService(
            OtpService otpService,
            UserStorePort userStore,
            SessionStorePort sessionStore,
            IdentityProviderPort idp,
            TokenIssuerPort tokenIssuer,
            CryptoPort crypto,
            OutboxPort outbox,
            AuditLogPort audit,
            @Value("${identity.tenant-id:00000000-0000-0000-0000-000000000001}") UUID tenantId,
            @Value("${identity.keycloak.customer-realm:superapp-customers}") String customerRealm,
            @Value("${identity.keycloak.enabled:true}") boolean keycloakEnabled,
            @Value("${identity.access-ttl-seconds:900}") int accessTtlSeconds,
            @Value("${identity.refresh-ttl-seconds:604800}") int refreshTtlSeconds) {
        this.otpService = otpService;
        this.userStore = userStore;
        this.sessionStore = sessionStore;
        this.idp = idp;
        this.tokenIssuer = tokenIssuer;
        this.crypto = crypto;
        this.outbox = outbox;
        this.audit = audit;
        this.tenantId = tenantId;
        this.customerRealm = customerRealm;
        this.keycloakEnabled = keycloakEnabled;
        this.accessTtlSeconds = accessTtlSeconds;
        this.refreshTtlSeconds = refreshTtlSeconds;
    }

    @Transactional(noRollbackFor = IdentityException.class)
    public RegistrationResult register(
            String otpToken, Pin pin, DeviceKey deviceKey, Language language, String requestId) {
        OtpStorePort.OtpTokenRecord verified =
                otpService.consumeOtpToken(otpToken, OtpPurpose.register, deviceKey.value());

        if (userStore.findUserByPhoneHash(verified.phoneHash()).isPresent()) {
            audit.record("anonymous", "USER_REGISTER", "phone_in_use", requestId, "DENIED");
            throw new IdentityException(ErrorCode.PHONE_IN_USE);
        }

        UUID userId = UUID.randomUUID();
        String subjectId = idp.createCustomer(userId, pin.value(), language, UserKind.customer);

        UserAccount user = UserAccount.registerCustomer(
                userId, tenantId, verified.phoneEnc(), verified.phoneHash(), language, customerRealm, subjectId);
        userStore.saveUser(user);

        Instant now = Instant.now();
        UserDevice device = UserDevice.trustNew(UUID.randomUUID(), userId, deviceKey.value(), deviceKey.value(), now);
        userStore.saveDevice(device);

        UUID sessionId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        IdentityProviderPort.TokenPair idpTokens = idp.authenticateCustomer(userId, pin.value());

        sessionStore.saveSession(new SessionStorePort.UserSessionRecord(
                sessionId, userId, device.id(), device.name(), "app",
                idpTokens.externalSessionId(), now, now.plusSeconds(refreshTtlSeconds), null, null));

        String refreshToken = crypto.randomOpaqueToken();
        sessionStore.saveRefreshToken(new SessionStorePort.RefreshTokenRecord(
                crypto.sha256Hex(refreshToken), familyId, sessionId, userId,
                idpTokens.refreshToken() == null ? null : crypto.encrypt(idpTokens.refreshToken()),
                null, now.plusSeconds(refreshTtlSeconds), null, null, null));

        String accessToken = keycloakEnabled
                ? idpTokens.accessToken()
                : tokenIssuer.issueAccessToken(
                        userId, null, UserKind.customer,
                        List.of("customer"),
                        List.of("PROFILE:READ", "DEVICE:MANAGE", "SESSION:MANAGE"),
                        sessionId, accessTtlSeconds);
        int expiresIn = keycloakEnabled ? idpTokens.expiresIn() : accessTtlSeconds;

        outbox.append(new UserRegisteredEvent(userId, UserKind.customer.name()), tenantId, sessionId, requestId);
        outbox.append(new DeviceChangedEvent(userId, null, device.id()), tenantId, sessionId, requestId);
        audit.record(userId.toString(), "USER_REGISTER", userId.toString(), requestId, "SUCCESS");

        return new RegistrationResult(userId, accessToken, refreshToken, expiresIn);
    }

    public record RegistrationResult(UUID userId, String accessToken, String refreshToken, int expiresIn) {}
}

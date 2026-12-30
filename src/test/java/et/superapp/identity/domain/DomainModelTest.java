package et.superapp.identity.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.Language;
import et.superapp.identity.domain.model.OtpChallenge;
import et.superapp.identity.domain.model.OtpPurpose;
import et.superapp.identity.domain.model.UserAccount;
import et.superapp.identity.domain.model.UserDevice;
import et.superapp.identity.domain.model.UserStatus;
import et.superapp.identity.domain.model.vo.DeviceKey;
import et.superapp.identity.domain.model.vo.EmailAddress;
import et.superapp.identity.domain.model.vo.OtpCode;
import et.superapp.identity.domain.model.vo.PhoneNumber;
import et.superapp.identity.domain.model.vo.Pin;
import et.superapp.identity.domain.service.RolePermissionCatalog;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class DomainModelTest {

    @Test
    void phoneNumberValidatesAndMasks() {
        PhoneNumber phone = new PhoneNumber("+251911234567");
        assertThat(phone.masked()).isEqualTo("+251*****4567");
        assertThat(phone.toString()).doesNotContain("91123");

        assertThatThrownBy(() -> new PhoneNumber("0911234567"))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.VALIDATION_FAILED);
    }

    @Test
    void pinAndOtpMaskToStringAndRequireSixDigits() {
        Pin pin = new Pin("482913");
        OtpCode code = new OtpCode("123456");
        assertThat(pin.toString()).doesNotContain("482913");
        assertThat(code.toString()).doesNotContain("123456");

        assertThatThrownBy(() -> new Pin("12345")).isInstanceOf(IdentityException.class);
        assertThatThrownBy(() -> new OtpCode("12ab56")).isInstanceOf(IdentityException.class);
    }

    @Test
    void deviceKeyAndEmailValidateAndMask() {
        assertThat(new DeviceKey("android-1").value()).isEqualTo("android-1");
        assertThatThrownBy(() -> new DeviceKey("")).isInstanceOf(IdentityException.class);
        assertThatThrownBy(() -> new DeviceKey("a".repeat(101))).isInstanceOf(IdentityException.class);

        EmailAddress email = new EmailAddress("  Staff@Example.COM ");
        assertThat(email.value()).isEqualTo("staff@example.com");
        assertThat(email.toString()).doesNotContain("staff");
        assertThatThrownBy(() -> new EmailAddress("not-an-email")).isInstanceOf(IdentityException.class);
    }

    @Test
    void userAccountLocksAfterFiveFailuresAndUnlocksAfterFifteenMinutes() {
        Instant now = Instant.parse("2026-12-30T06:00:00Z");
        UserAccount user = UserAccount.registerCustomer(
                UUID.randomUUID(), UUID.randomUUID(), new byte[]{1, 2}, "hash",
                Language.am, "superapp-customers", "sub-1");

        for (int i = 0; i < 4; i++) {
            assertThat(user.recordFailure(now, 5, Duration.ofMinutes(15))).isFalse();
            assertThat(user.isLockedAt(now)).isFalse();
        }
        assertThat(user.recordFailure(now, 5, Duration.ofMinutes(15))).isTrue();
        assertThat(user.status()).isEqualTo(UserStatus.locked);
        assertThat(user.isLockedAt(now.plus(Duration.ofMinutes(14)))).isTrue();
        assertThat(user.isLockedAt(now.plus(Duration.ofMinutes(15)))).isFalse();

        user.clearExpiredLock(now.plus(Duration.ofMinutes(15)));
        assertThat(user.status()).isEqualTo(UserStatus.active);
        assertThat(user.failedAttempts()).isZero();
    }

    @Test
    void linkingDifferentPartyRaisesConflict() {
        UserAccount user = UserAccount.registerCustomer(
                UUID.randomUUID(), UUID.randomUUID(), new byte[]{1}, "hash",
                Language.en, "superapp-customers", "sub");
        UUID party1 = UUID.randomUUID();
        UUID party2 = UUID.randomUUID();
        user.linkParty(party1);
        user.linkParty(party1);
        assertThatThrownBy(() -> user.linkParty(party2))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.CONFLICT);
    }

    @Test
    void otpChallengeEnforcesExpiryAndMaxAttempts() {
        Instant now = Instant.parse("2026-12-30T06:00:00Z");
        OtpChallenge challenge = OtpChallenge.create(
                UUID.randomUUID(), "ph", OtpPurpose.register, "dev-1", "ch", now.plusSeconds(300));

        challenge.assertUsable(now, 3);
        challenge.recordFailedAttempt(3);
        challenge.recordFailedAttempt(3);
        challenge.assertUsable(now, 3);
        challenge.recordFailedAttempt(3);
        assertThatThrownBy(() -> challenge.assertUsable(now, 3))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.CODE_INVALID);

        OtpChallenge expired = OtpChallenge.create(
                UUID.randomUUID(), "ph", OtpPurpose.login, "dev-1", "ch", now.minusSeconds(1));
        assertThatThrownBy(() -> expired.assertUsable(now, 3))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.CODE_EXPIRED);
    }

    @Test
    void deviceTrustAndRevocationWork() {
        Instant now = Instant.now();
        UserDevice device = UserDevice.trustNew(UUID.randomUUID(), UUID.randomUUID(), "k1", "Phone", now);
        assertThat(device.isTrusted()).isTrue();
        device.revoke(now.plusSeconds(5));
        assertThat(device.isTrusted()).isFalse();
        device.trust(now.plusSeconds(10));
        assertThat(device.isTrusted()).isTrue();
    }

    @Test
    void rolePermissionCatalogAndStaffPasswordPolicyWork() {
        assertThat(RolePermissionCatalog.permissionsForRoles(List.of("USER_ADMIN")))
                .contains("USER:CREATE", "USER:ASSIGN");
        assertThatThrownBy(() -> RolePermissionCatalog.validateStaffPassword("short123"))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.VALIDATION_FAILED);
        RolePermissionCatalog.validateStaffPassword("a-strong-12plus-password");
    }
}

package et.superapp.identity.adapter.out.persistence;

import et.superapp.identity.application.port.out.UserStorePort;
import et.superapp.identity.domain.model.Language;
import et.superapp.identity.domain.model.UserAccount;
import et.superapp.identity.domain.model.UserDevice;
import et.superapp.identity.domain.model.UserKind;
import et.superapp.identity.domain.model.UserStatus;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class UserStoreAdapter implements UserStorePort {

    private final JpaUserAccountRepository users;
    private final JpaUserDeviceRepository devices;
    private final JdbcTemplate jdbc;

    public UserStoreAdapter(
            JpaUserAccountRepository users,
            JpaUserDeviceRepository devices,
            JdbcTemplate jdbc) {
        this.users = users;
        this.devices = devices;
        this.jdbc = jdbc;
    }

    @Override
    public void saveUser(UserAccount user) {
        Instant now = Instant.now();
        UserAccountEntity entity = users.findById(user.userId())
                .map(existing -> {
                    existing.setPartyRef(user.partyRef());
                    existing.setStatus(user.status().name());
                    existing.setFailedAttempts(user.failedAttempts());
                    existing.setLockedUntil(user.lockedUntil());
                    existing.setKeycloakSubject(user.keycloakSubject());
                    existing.setUpdatedAt(now);
                    return existing;
                })
                .orElseGet(() -> new UserAccountEntity(
                        user.userId(), user.tenantId(), user.phoneEnc(), user.phoneHash(),
                        user.emailEnc(), user.emailHash(), user.partyRef(), user.kind().name(),
                        user.status().name(), user.failedAttempts(), user.lockedUntil(),
                        user.language().name(), user.keycloakRealm(), user.keycloakSubject(), now));
        users.saveAndFlush(entity);
    }

    @Override
    public Optional<UserAccount> findUserById(UUID userId) {
        return users.findById(userId).map(this::toDomain);
    }

    @Override
    public Optional<UserAccount> findUserByIdForUpdate(UUID userId) {
        return users.findByUserIdForUpdate(userId).map(this::toDomain);
    }

    @Override
    public Optional<UserAccount> findUserByKeycloakSubject(String keycloakSubject) {
        return users.findByKeycloakSubject(keycloakSubject).map(this::toDomain);
    }

    @Override
    public Optional<UserAccount> findUserByPhoneHash(String phoneHash) {
        return users.findByPhoneHash(phoneHash).map(this::toDomain);
    }

    @Override
    public Optional<UserAccount> findUserByPhoneHashForUpdate(String phoneHash) {
        return users.findByPhoneHashForUpdate(phoneHash).map(this::toDomain);
    }

    @Override
    public Optional<UserAccount> findUserByEmailHash(String emailHash) {
        return users.findByEmailHash(emailHash).map(this::toDomain);
    }

    @Override
    public List<UserAccount> findUsersByPartyRef(UUID partyRef) {
        return users.findByPartyRef(partyRef).stream().map(this::toDomain).toList();
    }

    @Override
    public void saveDevice(UserDevice device) {
        Instant now = Instant.now();
        UserDeviceEntity entity = devices.findById(device.id())
                .map(existing -> {
                    existing.setName(device.name());
                    existing.setTrustedAt(device.trustedAt());
                    existing.setRevokedAt(device.revokedAt());
                    existing.setUpdatedAt(now);
                    return existing;
                })
                .orElseGet(() -> new UserDeviceEntity(
                        device.id(), device.userId(), device.deviceKey(),
                        device.name(), device.trustedAt(), device.revokedAt(), now));
        devices.saveAndFlush(entity);
    }

    @Override
    public Optional<UserDevice> findDeviceById(UUID deviceId) {
        return devices.findById(deviceId).map(this::toDomain);
    }

    @Override
    public Optional<UserDevice> findDeviceByUserAndKey(UUID userId, String deviceKey) {
        return devices.findByUserIdAndDeviceKey(userId, deviceKey).map(this::toDomain);
    }

    @Override
    public List<UserDevice> findActiveDevicesByUser(UUID userId) {
        return devices.findByUserIdAndRevokedAtIsNullAndTrustedAtIsNotNull(userId)
                .stream().map(this::toDomain).toList();
    }

    @Override
    public void replaceStaffRoles(UUID userId, List<String> roles, UUID assignedBy) {
        jdbc.update("DELETE FROM staff_role_assignment WHERE user_id = ?", userId);
        Timestamp now = Timestamp.from(Instant.now());
        for (String role : roles) {
            jdbc.update(
                    "INSERT INTO staff_role_assignment (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)",
                    userId, role, assignedBy, now);
        }
    }

    @Override
    public List<String> findStaffRoles(UUID userId) {
        return jdbc.queryForList(
                "SELECT role FROM staff_role_assignment WHERE user_id = ? ORDER BY role",
                String.class, userId);
    }

    private UserAccount toDomain(UserAccountEntity e) {
        return new UserAccount(
                e.getUserId(), e.getTenantId(), e.getPhoneEnc(), e.getPhoneHash(),
                e.getEmailEnc(), e.getEmailHash(), e.getPartyRef(),
                UserKind.valueOf(e.getKind()), UserStatus.valueOf(e.getStatus()),
                e.getFailedAttempts(), e.getLockedUntil(), Language.valueOf(e.getLanguage()),
                e.getKeycloakRealm(), e.getKeycloakSubject());
    }

    private UserDevice toDomain(UserDeviceEntity e) {
        return new UserDevice(
                e.getId(), e.getUserId(), e.getDeviceKey(),
                e.getName(), e.getTrustedAt(), e.getRevokedAt());
    }
}

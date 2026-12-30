package et.superapp.identity.application.port.out;

import et.superapp.identity.domain.model.UserAccount;
import et.superapp.identity.domain.model.UserDevice;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserStorePort {
    void saveUser(UserAccount user);
    Optional<UserAccount> findUserById(UUID userId);
    Optional<UserAccount> findUserByIdForUpdate(UUID userId);
    Optional<UserAccount> findUserByKeycloakSubject(String keycloakSubject);
    Optional<UserAccount> findUserByPhoneHash(String phoneHash);
    Optional<UserAccount> findUserByPhoneHashForUpdate(String phoneHash);
    Optional<UserAccount> findUserByEmailHash(String emailHash);
    List<UserAccount> findUsersByPartyRef(UUID partyRef);

    void saveDevice(UserDevice device);
    Optional<UserDevice> findDeviceById(UUID deviceId);
    Optional<UserDevice> findDeviceByUserAndKey(UUID userId, String deviceKey);
    List<UserDevice> findActiveDevicesByUser(UUID userId);

    void replaceStaffRoles(UUID userId, List<String> roles, UUID assignedBy);
    List<String> findStaffRoles(UUID userId);
}

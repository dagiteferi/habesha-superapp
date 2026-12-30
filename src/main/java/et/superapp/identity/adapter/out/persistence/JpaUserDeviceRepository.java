package et.superapp.identity.adapter.out.persistence;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface JpaUserDeviceRepository extends JpaRepository<UserDeviceEntity, UUID> {
    Optional<UserDeviceEntity> findByUserIdAndDeviceKey(UUID userId, String deviceKey);
    List<UserDeviceEntity> findByUserIdAndRevokedAtIsNullAndTrustedAtIsNotNull(UUID userId);
}

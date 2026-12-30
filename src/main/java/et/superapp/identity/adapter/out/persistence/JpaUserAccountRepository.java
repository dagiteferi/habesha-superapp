package et.superapp.identity.adapter.out.persistence;

import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

interface JpaUserAccountRepository extends JpaRepository<UserAccountEntity, UUID> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT u FROM UserAccountEntity u WHERE u.userId = :userId")
    Optional<UserAccountEntity> findByUserIdForUpdate(UUID userId);

    Optional<UserAccountEntity> findByPhoneHash(String phoneHash);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT u FROM UserAccountEntity u WHERE u.phoneHash = :phoneHash")
    Optional<UserAccountEntity> findByPhoneHashForUpdate(String phoneHash);

    Optional<UserAccountEntity> findByEmailHash(String emailHash);

    Optional<UserAccountEntity> findByKeycloakSubject(String keycloakSubject);

    List<UserAccountEntity> findByPartyRef(UUID partyRef);
}

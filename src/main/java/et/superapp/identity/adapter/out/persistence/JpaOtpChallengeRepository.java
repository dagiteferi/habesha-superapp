package et.superapp.identity.adapter.out.persistence;

import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

interface JpaOtpChallengeRepository extends JpaRepository<OtpChallengeEntity, UUID> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT c FROM OtpChallengeEntity c WHERE c.id = :id")
    Optional<OtpChallengeEntity> findByIdForUpdate(UUID id);
}

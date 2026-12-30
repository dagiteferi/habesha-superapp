package et.superapp.identity.adapter.out.persistence;

import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

interface JpaOtpTokenRepository extends JpaRepository<OtpTokenEntity, String> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT t FROM OtpTokenEntity t WHERE t.tokenHash = :tokenHash")
    Optional<OtpTokenEntity> findByTokenHashForUpdate(String tokenHash);
}

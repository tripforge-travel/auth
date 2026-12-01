package travel.tripforge.auth.session;

import java.time.Instant;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

public interface SessionRepository extends JpaRepository<Session, UUID> {

    @Modifying
    @Query("delete from Session s where s.expiresAt < :before or s.revokedAt < :before")
    int deleteEndedBefore(Instant before);
}

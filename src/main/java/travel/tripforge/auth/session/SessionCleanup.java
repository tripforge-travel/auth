package travel.tripforge.auth.session;

import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import travel.tripforge.auth.config.AuthProperties;

/** Deletes sessions that ended (expired or revoked) longer ago than the retention period. */
@Component
public class SessionCleanup {

    private static final Logger log = LoggerFactory.getLogger(SessionCleanup.class);

    private final SessionRepository sessions;
    private final AuthProperties properties;
    private final Clock clock;

    public SessionCleanup(SessionRepository sessions, AuthProperties properties, Clock clock) {
        this.sessions = sessions;
        this.properties = properties;
        this.clock = clock;
    }

    @Scheduled(initialDelayString = "${auth.sessions.cleanup-interval:PT1H}",
            fixedDelayString = "${auth.sessions.cleanup-interval:PT1H}")
    @Transactional
    public int deleteEndedSessions() {
        int deleted = sessions.deleteEndedBefore(clock.instant().minus(properties.sessions().retention()));
        if (deleted > 0) {
            log.info("Deleted {} ended sessions", deleted);
        }
        return deleted;
    }
}

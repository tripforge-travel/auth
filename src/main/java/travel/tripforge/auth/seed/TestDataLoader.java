package travel.tripforge.auth.seed;

import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import travel.tripforge.auth.config.AuthProperties;
import travel.tripforge.auth.credential.Credential;

/**
 * Loads test customers' login credentials on first start, when the credentials table is empty. Every test
 * customer gets the same password ({@code auth.seed.password}), hashed once. Inserts skip rows that already
 * exist, so replicas starting together do not fail each other. Readiness is reported only after it is done.
 */
@Component
@ConditionalOnProperty(name = "auth.seed.enabled", havingValue = "true", matchIfMissing = true)
public class TestDataLoader implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(TestDataLoader.class);
    private static final String INSERT = "INSERT INTO credentials (customer_id, email, password_hash, created_at) "
            + "VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING";

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final PasswordEncoder passwordEncoder;
    private final AuthProperties.Seed seed;
    private final Clock clock;

    public TestDataLoader(JdbcTemplate jdbc, TransactionTemplate tx, PasswordEncoder passwordEncoder,
            AuthProperties properties, Clock clock) {
        this.jdbc = jdbc;
        this.tx = tx;
        this.passwordEncoder = passwordEncoder;
        this.seed = properties.seed();
        this.clock = clock;
    }

    @Override
    public void run(ApplicationArguments args) {
        load();
    }

    /** @return the number of credentials inserted */
    public int load() {
        Long existing = jdbc.queryForObject("SELECT COUNT(*) FROM credentials", Long.class);
        if (existing != null && existing > 0) {
            log.info("Credentials table has {} rows, not loading test data", existing);
            return 0;
        }
        if (seed.customers() == 0) {
            return 0;
        }
        log.info("Loading {} test customers' credentials", seed.customers());
        String hash = passwordEncoder.encode(seed.password());
        Timestamp now = Timestamp.from(Instant.now(clock));
        int inserted = 0;
        for (int from = 1; from <= seed.customers(); from += seed.batchSize()) {
            int to = Math.min(seed.customers(), from + seed.batchSize() - 1);
            List<Object[]> rows = new ArrayList<>(to - from + 1);
            for (int i = from; i <= to; i++) {
                rows.add(new Object[] {String.format(seed.customerIdFormat(), i),
                        Credential.normalise(String.format(seed.emailFormat(), i)), hash, now});
            }
            int[] counts = tx.execute(status -> jdbc.batchUpdate(INSERT, rows));
            for (int c : counts) {
                inserted += c == Statement.SUCCESS_NO_INFO ? 1 : Math.max(c, 0);
            }
        }
        log.info("Loaded {} test customers' credentials", inserted);
        return inserted;
    }
}

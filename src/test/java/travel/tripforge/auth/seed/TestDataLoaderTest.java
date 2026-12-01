package travel.tripforge.auth.seed;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import travel.tripforge.auth.config.AuthProperties;
import travel.tripforge.auth.credential.Credential;
import travel.tripforge.auth.credential.CredentialRepository;

@DataJpaTest
@ActiveProfiles("test")
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class TestDataLoaderTest {

    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    PlatformTransactionManager txManager;
    @Autowired
    CredentialRepository credentials;

    @Test
    void loadsTheConfiguredCountOnceInBatches() {
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(4);
        AuthProperties properties = new AuthProperties(
                new AuthProperties.Jwt("unused-signing-key-0123456789abcdef", "tripforge-auth", Duration.ofHours(1)),
                new AuthProperties.Password(4), new AuthProperties.Sessions(Duration.ofHours(1), Duration.ofDays(1)),
                new AuthProperties.Seed(true, 25, "cust-%06d", "Customer%06d@tripforge.test", "pw-1", 10));
        TestDataLoader loader = new TestDataLoader(jdbc, new TransactionTemplate(txManager), encoder, properties,
                Clock.systemUTC());

        assertThat(loader.load()).isEqualTo(25);
        assertThat(credentials.count()).isEqualTo(25);
        Credential last = credentials.findById("cust-000025").orElseThrow();
        assertThat(last.getEmail()).isEqualTo("customer000025@tripforge.test");
        assertThat(encoder.matches("pw-1", last.getPasswordHash())).isTrue();

        assertThat(loader.load()).isZero();
        assertThat(credentials.count()).isEqualTo(25);

        jdbc.update("DELETE FROM credentials");
    }
}

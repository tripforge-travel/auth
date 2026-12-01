package travel.tripforge.auth.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import travel.tripforge.auth.config.AuthProperties;
import travel.tripforge.auth.credential.Credential;
import travel.tripforge.auth.credential.CredentialRepository;
import travel.tripforge.auth.support.MutableClock;
import travel.tripforge.auth.token.TokenService;

@DataJpaTest
@ActiveProfiles("test")
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({AuthService.class, TokenService.class, SessionCleanup.class, AuthServiceTest.Config.class})
class AuthServiceTest {

    @TestConfiguration
    @EnableConfigurationProperties(AuthProperties.class)
    static class Config {
        @Bean
        MutableClock clock() {
            return new MutableClock(Instant.parse("2026-03-12T10:00:00Z"));
        }

        @Bean
        PasswordEncoder passwordEncoder() {
            return new BCryptPasswordEncoder(4);
        }
    }

    @Autowired
    AuthService auth;
    @Autowired
    CredentialRepository credentials;
    @Autowired
    SessionRepository sessions;
    @Autowired
    SessionCleanup cleanup;
    @Autowired
    TokenService tokens;
    @Autowired
    PasswordEncoder encoder;
    @Autowired
    MutableClock clock;

    @BeforeEach
    void customer() {
        credentials.save(new Credential("cust-000001", "Ada@Example.test", encoder.encode("s3cret"),
                Instant.parse("2026-01-01T00:00:00Z")));
    }

    @Test
    void loginOpensASessionAndTheTokenVerifies() {
        AuthService.LoginResult login = auth.login("ada@example.test", "s3cret").orElseThrow();

        assertThat(login.customerId()).isEqualTo("cust-000001");
        assertThat(login.expiresAt()).isEqualTo(clock.instant().plus(Duration.ofHours(1)));
        assertThat(sessions.findById(login.sessionId())).isPresent();

        AuthService.Verification v = auth.verify(login.token());
        assertThat(v.active()).isTrue();
        assertThat(v.customerId()).isEqualTo("cust-000001");
        assertThat(v.sessionId()).isEqualTo(login.sessionId());
    }

    @Test
    void emailIsCaseAndWhitespaceInsensitive() {
        assertThat(auth.login("  ADA@example.TEST ", "s3cret")).isPresent();
    }

    @Test
    void wrongPasswordOrUnknownEmailIsRefused() {
        assertThat(auth.login("ada@example.test", "wrong")).isEmpty();
        assertThat(auth.login("nobody@example.test", "s3cret")).isEmpty();
        assertThat(sessions.count()).isZero();
    }

    @Test
    void logoutRevokesTheSession() {
        String token = auth.login("ada@example.test", "s3cret").orElseThrow().token();

        assertThat(auth.logout(token)).isTrue();
        assertThat(auth.verify(token).active()).isFalse();
        assertThat(auth.logout(token)).isTrue();
        assertThat(auth.logout("garbage")).isFalse();
    }

    @Test
    void tokenStopsVerifyingWhenItExpires() {
        String token = auth.login("ada@example.test", "s3cret").orElseThrow().token();
        clock.advance(Duration.ofMinutes(61));
        assertThat(auth.verify(token).active()).isFalse();
    }

    @Test
    void validlySignedTokenWithoutASessionIsInactive() {
        String token = tokens.issue("cust-000001", UUID.randomUUID(), clock.instant(),
                clock.instant().plusSeconds(600));
        assertThat(auth.verify(token).active()).isFalse();
        assertThat(auth.verify("garbage")).isEqualTo(AuthService.Verification.INACTIVE);
    }

    @Test
    void cleanupDeletesSessionsThatEndedBeforeTheRetention() {
        String ended = auth.login("ada@example.test", "s3cret").orElseThrow().token();
        auth.logout(ended);
        clock.advance(Duration.ofDays(2));
        AuthService.LoginResult open = auth.login("ada@example.test", "s3cret").orElseThrow();

        assertThat(cleanup.deleteEndedSessions()).isEqualTo(1);
        assertThat(sessions.findAll()).extracting(Session::getId).containsExactly(open.sessionId());
    }

    @Test
    void clockBeanIsTheMutableOne(@Autowired Clock injected) {
        assertThat(injected).isSameAs(clock);
    }
}

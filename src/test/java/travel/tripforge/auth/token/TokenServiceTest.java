package travel.tripforge.auth.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import travel.tripforge.auth.config.AuthProperties;
import travel.tripforge.auth.support.MutableClock;

class TokenServiceTest {

    static final String KEY = "unit-test-signing-key-0123456789abcdef";
    final MutableClock clock = new MutableClock(Instant.parse("2026-03-12T10:00:00Z"));

    static AuthProperties properties(String key, String issuer) {
        return new AuthProperties(new AuthProperties.Jwt(key, issuer, Duration.ofHours(1)),
                new AuthProperties.Password(4), new AuthProperties.Sessions(Duration.ofHours(1), Duration.ofDays(1)),
                new AuthProperties.Seed(false, 0, "c%d", "c%d@x", "p", 10));
    }

    TokenService service() {
        return new TokenService(properties(KEY, "tripforge-auth"), clock);
    }

    @Test
    void issuedTokenReadsBack() {
        UUID sid = UUID.randomUUID();
        Instant exp = clock.instant().plus(Duration.ofHours(1));
        String token = service().issue("cust-1", sid, clock.instant(), exp);

        assertThat(service().read(token)).hasValueSatisfying(c -> {
            assertThat(c.customerId()).isEqualTo("cust-1");
            assertThat(c.sessionId()).isEqualTo(sid);
            assertThat(c.expiresAt()).isEqualTo(exp);
        });
    }

    @Test
    void expiredTokenIsRejected() {
        TokenService service = service();
        String token = service.issue("cust-1", UUID.randomUUID(), clock.instant(), clock.instant().plusSeconds(60));
        clock.advance(Duration.ofMinutes(2));
        assertThat(service.read(token)).isEmpty();
    }

    @Test
    void tamperedOrForeignTokensAreRejected() {
        String token = service().issue("cust-1", UUID.randomUUID(), clock.instant(), clock.instant().plusSeconds(60));
        String[] parts = token.split("\\.");
        String tampered = parts[0] + "." + parts[1] + "." + new StringBuilder(parts[2]).reverse();
        TokenService otherKey = new TokenService(properties("another-signing-key-0123456789abcdef", "tripforge-auth"),
                clock);
        TokenService otherIssuer = new TokenService(properties(KEY, "someone-else"), clock);

        assertThat(service().read(tampered)).isEmpty();
        assertThat(otherKey.read(token)).isEmpty();
        assertThat(otherIssuer.read(token)).isEmpty();
        assertThat(service().read("not-a-jwt")).isEmpty();
        assertThat(service().read("")).isEmpty();
    }

    @Test
    void shortSigningKeyFailsFast() {
        assertThatThrownBy(() -> new TokenService(properties("too-short", "tripforge-auth"), clock))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_SIGNING_KEY");
    }
}

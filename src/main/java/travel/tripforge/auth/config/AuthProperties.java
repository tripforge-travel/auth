package travel.tripforge.auth.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/** auth's configuration. */
@Validated
@ConfigurationProperties("auth")
public record AuthProperties(
        @Valid @NotNull Jwt jwt,
        @Valid @NotNull @DefaultValue Password password,
        @Valid @NotNull @DefaultValue Sessions sessions,
        @Valid @NotNull @DefaultValue Seed seed) {

    /**
     * Token signing.
     *
     * @param signingKey HMAC-SHA256 key (from the {@code JWT_SIGNING_KEY} secret), at least 32 bytes
     * @param issuer the {@code iss} claim
     * @param ttl how long a token (and its session) is valid
     */
    public record Jwt(
            @NotBlank String signingKey,
            @DefaultValue("tripforge-auth") @NotBlank String issuer,
            @DefaultValue("1h") @NotNull Duration ttl) {
    }

    /** @param bcryptStrength BCrypt cost factor for stored password hashes */
    public record Password(@DefaultValue("10") @Min(4) @Max(31) int bcryptStrength) {
    }

    /**
     * @param cleanupInterval how often expired sessions are deleted
     * @param retention how long an expired or revoked session is kept before it is deleted
     */
    public record Sessions(
            @DefaultValue("PT1H") @NotNull Duration cleanupInterval,
            @DefaultValue("1d") @NotNull Duration retention) {
    }

    /**
     * Test data: login credentials created on first start when the credentials table is empty.
     *
     * @param enabled whether to load test data at all
     * @param customers how many customers to create
     * @param customerIdFormat {@link String#format} pattern for the customer id, given the index 1..n
     * @param emailFormat {@link String#format} pattern for the email, given the index 1..n
     * @param password the password every test customer gets
     * @param batchSize rows per insert batch
     */
    public record Seed(
            @DefaultValue("true") boolean enabled,
            @DefaultValue("100") @Min(0) int customers,
            @DefaultValue("cust-%06d") @NotBlank String customerIdFormat,
            @DefaultValue("customer%06d@tripforge.test") @NotBlank String emailFormat,
            @DefaultValue("tripforge-test") @NotBlank String password,
            @DefaultValue("1000") @Min(1) int batchSize) {
    }
}

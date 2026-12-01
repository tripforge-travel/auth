package travel.tripforge.auth.session;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import travel.tripforge.auth.config.AuthProperties;
import travel.tripforge.auth.credential.Credential;
import travel.tripforge.auth.credential.CredentialRepository;
import travel.tripforge.auth.token.TokenService;
import travel.tripforge.auth.token.TokenService.TokenClaims;

/** Login, token verification and logout. */
@Service
public class AuthService {

    private final CredentialRepository credentials;
    private final SessionRepository sessions;
    private final TokenService tokens;
    private final PasswordEncoder passwordEncoder;
    private final AuthProperties properties;
    private final Clock clock;
    /** Compared against when the email is unknown, so unknown and known emails take the same time. */
    private final String dummyHash;

    public AuthService(CredentialRepository credentials, SessionRepository sessions, TokenService tokens,
            PasswordEncoder passwordEncoder, AuthProperties properties, Clock clock) {
        this.credentials = credentials;
        this.sessions = sessions;
        this.tokens = tokens;
        this.passwordEncoder = passwordEncoder;
        this.properties = properties;
        this.clock = clock;
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    /** Checks the password and opens a session. */
    @Transactional
    public Optional<LoginResult> login(String email, String password) {
        Optional<Credential> credential = credentials.findByEmail(Credential.normalise(email));
        if (credential.isEmpty()) {
            passwordEncoder.matches(password, dummyHash);
            return Optional.empty();
        }
        if (!passwordEncoder.matches(password, credential.get().getPasswordHash())) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        Instant expiresAt = now.plus(properties.jwt().ttl());
        Session session = sessions.save(
                new Session(UUID.randomUUID(), credential.get().getCustomerId(), now, expiresAt));
        String token = tokens.issue(session.getCustomerId(), session.getId(), now, expiresAt);
        return Optional.of(new LoginResult(token, session.getCustomerId(), session.getId(), expiresAt));
    }

    /** A token is active when it is correctly signed, not expired, and its session is still open. */
    @Transactional(readOnly = true)
    public Verification verify(String token) {
        Optional<TokenClaims> claims = tokens.read(token);
        if (claims.isEmpty()) {
            return Verification.INACTIVE;
        }
        Instant now = clock.instant();
        return sessions.findById(claims.get().sessionId())
                .filter(s -> s.isActiveAt(now))
                .filter(s -> s.getCustomerId().equals(claims.get().customerId()))
                .map(s -> new Verification(true, s.getCustomerId(), s.getId(), s.getExpiresAt()))
                .orElse(Verification.INACTIVE);
    }

    /**
     * Revokes the token's session (a no-op when it is already revoked).
     *
     * @return false when the token is not valid (bad signature, malformed or expired)
     */
    @Transactional
    public boolean logout(String token) {
        Optional<TokenClaims> claims = tokens.read(token);
        if (claims.isEmpty()) {
            return false;
        }
        sessions.findById(claims.get().sessionId()).ifPresent(s -> s.revoke(clock.instant()));
        return true;
    }

    public record LoginResult(String token, String customerId, UUID sessionId, Instant expiresAt) {
    }

    public record Verification(boolean active, String customerId, UUID sessionId, Instant expiresAt) {
        public static final Verification INACTIVE = new Verification(false, null, null, null);
    }
}

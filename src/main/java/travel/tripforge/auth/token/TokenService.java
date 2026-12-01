package travel.tripforge.auth.token;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.Optional;
import java.util.UUID;
import javax.crypto.SecretKey;
import org.springframework.stereotype.Component;
import travel.tripforge.auth.config.AuthProperties;

/**
 * Signs and reads access tokens: compact JWS, HMAC-SHA256 with the {@code JWT_SIGNING_KEY} secret.
 * Claims: {@code iss}, {@code sub} (customer id), {@code jti} (session id), {@code iat}, {@code exp}.
 */
@Component
public class TokenService {

    /** HS256 needs a key of at least 256 bits. */
    static final int MIN_KEY_BYTES = 32;

    private final SecretKey key;
    private final String issuer;
    private final JwtParser parser;

    public TokenService(AuthProperties properties, Clock clock) {
        byte[] keyBytes = properties.jwt().signingKey().getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < MIN_KEY_BYTES) {
            throw new IllegalStateException("auth.jwt.signing-key (JWT_SIGNING_KEY) must be at least "
                    + MIN_KEY_BYTES + " bytes for HS256, got " + keyBytes.length);
        }
        this.key = Keys.hmacShaKeyFor(keyBytes);
        this.issuer = properties.jwt().issuer();
        this.parser = Jwts.parser()
                .verifyWith(key)
                .requireIssuer(issuer)
                .clock(() -> Date.from(clock.instant()))
                .build();
    }

    public String issue(String customerId, UUID sessionId, Instant issuedAt, Instant expiresAt) {
        return Jwts.builder()
                .issuer(issuer)
                .subject(customerId)
                .id(sessionId.toString())
                .issuedAt(Date.from(issuedAt))
                .expiration(Date.from(expiresAt))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    /** @return the token's claims when the signature, issuer and expiry are valid; empty otherwise */
    public Optional<TokenClaims> read(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        try {
            Claims claims = parser.parseSignedClaims(token).getPayload();
            if (claims.getSubject() == null || claims.getId() == null || claims.getExpiration() == null) {
                return Optional.empty();
            }
            return Optional.of(new TokenClaims(claims.getSubject(), UUID.fromString(claims.getId()),
                    claims.getExpiration().toInstant()));
        } catch (JwtException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    public record TokenClaims(String customerId, UUID sessionId, Instant expiresAt) {
    }
}

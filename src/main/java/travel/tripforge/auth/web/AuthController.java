package travel.tripforge.auth.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.lang.Nullable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import travel.tripforge.auth.session.AuthService;
import travel.tripforge.auth.session.AuthService.Verification;

@RestController
public class AuthController {

    private static final String BEARER = "Bearer ";

    private final AuthService authService;
    private final Clock clock;

    public AuthController(AuthService authService, Clock clock) {
        this.authService = authService;
        this.clock = clock;
    }

    /** Email + password in, bearer token out. */
    @PostMapping(path = "/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest request) {
        return authService.login(request.email(), request.password())
                .<ResponseEntity<?>>map(r -> ResponseEntity.ok(new LoginResponse(r.token(), "Bearer",
                        Math.max(0, Duration.between(clock.instant(), r.expiresAt()).toSeconds()),
                        r.expiresAt(), r.customerId())))
                .orElseGet(() -> unauthorized("Email or password is wrong"));
    }

    /**
     * Token introspection, used by gateway on every public call. Always 200 for a well-formed request;
     * {@code active} says whether the token is valid.
     */
    @PostMapping(path = "/tokens/verify", consumes = MediaType.APPLICATION_JSON_VALUE)
    public VerifyResponse verify(@Valid @RequestBody TokenRequest request) {
        Verification v = authService.verify(request.token());
        return new VerifyResponse(v.active(), v.customerId(), v.sessionId(), v.expiresAt());
    }

    /** Ends the session of the token, given as {@code Authorization: Bearer} or as {@code {"token": ...}}. */
    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false)
            @Nullable String authorization, @RequestBody(required = false) @Nullable TokenRequest body) {
        String token = bearer(authorization);
        if (token == null && body != null) {
            token = body.token();
        }
        if (token == null || token.isBlank()) {
            return problem(HttpStatus.BAD_REQUEST, "A token is required");
        }
        if (!authService.logout(token)) {
            return unauthorized("The token is not valid");
        }
        return ResponseEntity.noContent().build();
    }

    @Nullable
    private static String bearer(@Nullable String header) {
        if (header == null || !header.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
            return null;
        }
        return header.substring(BEARER.length()).trim();
    }

    private static ResponseEntity<ProblemDetail> unauthorized(String detail) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).header(HttpHeaders.WWW_AUTHENTICATE, "Bearer")
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(ProblemDetail.forStatusAndDetail(HttpStatus.UNAUTHORIZED, detail));
    }

    private static ResponseEntity<ProblemDetail> problem(HttpStatus status, String detail) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(ProblemDetail.forStatusAndDetail(status, detail));
    }

    public record LoginRequest(@NotBlank @Size(max = 320) String email, @NotBlank @Size(max = 200) String password) {
    }

    public record LoginResponse(String accessToken, String tokenType, long expiresIn, Instant expiresAt,
            String customerId) {
    }

    public record TokenRequest(@NotBlank @Size(max = 4096) String token) {
    }

    public record VerifyResponse(boolean active, String customerId, UUID sessionId, Instant expiresAt) {
    }
}

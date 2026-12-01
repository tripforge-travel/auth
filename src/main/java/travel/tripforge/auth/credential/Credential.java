package travel.tripforge.auth.credential;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/** A customer's login: email and password hash. */
@Entity
@Table(name = "credentials")
public class Credential {

    @Id
    @Column(name = "customer_id", length = 64)
    private String customerId;

    @Column(nullable = false, length = 320)
    private String email;

    @Column(name = "password_hash", nullable = false, length = 100)
    private String passwordHash;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected Credential() {
    }

    public Credential(String customerId, String email, String passwordHash, Instant createdAt) {
        this.customerId = customerId;
        this.email = normalise(email);
        this.passwordHash = passwordHash;
        this.createdAt = createdAt;
    }

    public static String normalise(String email) {
        return email.trim().toLowerCase(java.util.Locale.ROOT);
    }

    public String getCustomerId() {
        return customerId;
    }

    public String getEmail() {
        return email;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}

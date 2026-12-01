package travel.tripforge.auth.credential;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CredentialRepository extends JpaRepository<Credential, String> {

    Optional<Credential> findByEmail(String email);
}

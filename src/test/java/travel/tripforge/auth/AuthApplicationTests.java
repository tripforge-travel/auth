package travel.tripforge.auth;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/** The whole service on H2: Flyway, test data, login, verify, logout, actuator. */
@SpringBootTest(properties = {"auth.seed.enabled=true", "auth.seed.customers=3"})
@ActiveProfiles("test")
@AutoConfigureMockMvc
@AutoConfigureObservability(tracing = false)
class AuthApplicationTests {

    @Autowired
    MockMvc mvc;
    @Autowired
    ObjectMapper objectMapper;

    @Test
    void seededCustomerCanLogInVerifyAndLogOut() throws Exception {
        String body = mvc.perform(post("/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"customer000002@tripforge.test\",\"password\":\"tripforge-test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.customerId").value("cust-000002"))
                .andReturn().getResponse().getContentAsString();
        String token = objectMapper.readTree(body).get("accessToken").asText();
        String verify = objectMapper.writeValueAsString(java.util.Map.of("token", token));

        mvc.perform(post("/tokens/verify").contentType(MediaType.APPLICATION_JSON).content(verify))
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.customerId").value("cust-000002"));

        mvc.perform(post("/logout").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isNoContent());

        mvc.perform(post("/tokens/verify").contentType(MediaType.APPLICATION_JSON).content(verify))
                .andExpect(jsonPath("$.active").value(false));
    }

    @Test
    void actuatorEndpoints() throws Exception {
        mvc.perform(get("/actuator/health/readiness")).andExpect(status().isOk());
        mvc.perform(get("/actuator/health/liveness")).andExpect(status().isOk());
        mvc.perform(get("/actuator/info")).andExpect(status().isOk());
        mvc.perform(get("/actuator/env")).andExpect(status().isOk());
        mvc.perform(get("/actuator/prometheus")).andExpect(status().isOk())
                .andExpect(content().string(containsString("hikaricp_connections")));
    }
}

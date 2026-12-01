package travel.tripforge.auth.web;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import travel.tripforge.auth.session.AuthService;
import travel.tripforge.auth.session.AuthService.LoginResult;
import travel.tripforge.auth.session.AuthService.Verification;

@WebMvcTest(AuthController.class)
@ActiveProfiles("test")
class AuthControllerTest {

    static final Instant NOW = Instant.parse("2026-03-12T10:00:00Z");
    static final UUID SID = UUID.fromString("00000000-0000-0000-0000-000000000001");

    @TestConfiguration
    static class Config {
        @Bean
        Clock clock() {
            return Clock.fixed(NOW, ZoneOffset.UTC);
        }
    }

    @Autowired
    MockMvc mvc;

    @MockBean
    AuthService auth;

    @Test
    void loginReturnsABearerToken() throws Exception {
        given(auth.login("a@b.test", "pw"))
                .willReturn(Optional.of(new LoginResult("jwt", "cust-1", SID, NOW.plusSeconds(3600))));
        mvc.perform(post("/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"a@b.test\",\"password\":\"pw\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("jwt"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(3600))
                .andExpect(jsonPath("$.customerId").value("cust-1"));
    }

    @Test
    void badCredentialsGive401() throws Exception {
        given(auth.login(anyString(), anyString())).willReturn(Optional.empty());
        mvc.perform(post("/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"a@b.test\",\"password\":\"nope\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));
    }

    @Test
    void loginValidatesItsInput() throws Exception {
        mvc.perform(post("/login").contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"\"}"))
                .andExpect(status().isBadRequest());
        verifyNoInteractions(auth);
    }

    @Test
    void verifyReportsActiveTokens() throws Exception {
        given(auth.verify("good")).willReturn(new Verification(true, "cust-1", SID, NOW.plusSeconds(60)));
        mvc.perform(post("/tokens/verify").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"good\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.customerId").value("cust-1"))
                .andExpect(jsonPath("$.sessionId").value(SID.toString()));
    }

    @Test
    void verifyReportsInactiveTokensWith200() throws Exception {
        given(auth.verify("bad")).willReturn(Verification.INACTIVE);
        mvc.perform(post("/tokens/verify").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"bad\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false))
                .andExpect(jsonPath("$.customerId").doesNotExist());
    }

    @Test
    void logoutTakesTheBearerHeaderOrTheBody() throws Exception {
        given(auth.logout("t1")).willReturn(true);
        given(auth.logout("t2")).willReturn(true);
        mvc.perform(post("/logout").header(HttpHeaders.AUTHORIZATION, "Bearer t1"))
                .andExpect(status().isNoContent());
        mvc.perform(post("/logout").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"t2\"}"))
                .andExpect(status().isNoContent());
        verify(auth).logout("t1");
        verify(auth).logout("t2");
    }

    @Test
    void logoutWithoutOrWithABadToken() throws Exception {
        given(auth.logout("bad")).willReturn(false);
        mvc.perform(post("/logout")).andExpect(status().isBadRequest());
        mvc.perform(post("/logout").header(HttpHeaders.AUTHORIZATION, "Bearer bad"))
                .andExpect(status().isUnauthorized());
    }
}

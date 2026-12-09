package com.sentinelwatch;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelwatch.entity.Role;
import com.sentinelwatch.entity.RoleName;
import com.sentinelwatch.entity.User;
import com.sentinelwatch.repository.RoleRepository;
import com.sentinelwatch.repository.UserRepository;
import com.sentinelwatch.support.PostgresTestContainer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end controller tests over the real Spring context (real PostgreSQL,
 * security filter chain, schema). Each test runs inside a transaction that
 * rolls back, so nothing written here leaks into the shared database.
 *
 * <p>The datasource is supplied by {@link PostgresTestContainer}, so no locally
 * installed PostgreSQL is required. Without a Docker daemon the class is
 * skipped by {@code disabledWithoutDocker} instead of failing the build.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
@Testcontainers(disabledWithoutDocker = true)
@Import(PostgresTestContainer.class)
class ApiIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @BeforeEach
    void setUp() {
        ensureAnalystUser();
    }

    private void ensureAnalystUser() {
        if (userRepository.findByUsername("analyst_it").isEmpty()) {
            Role analystRole = roleRepository.findByName(RoleName.ROLE_ANALYST)
                .orElseGet(() -> roleRepository.save(new Role(RoleName.ROLE_ANALYST)));
            User analyst = new User();
            analyst.setUsername("analyst_it");
            analyst.setEmail("analyst_it@sentinelwatch.local");
            analyst.setPasswordHash(passwordEncoder.encode("AnalystPass123!"));
            analyst.setEnabled(true);
            analyst.setCreatedAt(Instant.now());
            analyst.setRoles(Set.of(analystRole));
            userRepository.save(analyst);
        }
    }

    private JsonNode login(String username, String password) throws Exception {
        String body = objectMapper.writeValueAsString(new java.util.HashMap<>() {{
            put("username", username);
            put("password", password);
        }});
        String response = mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
            .andExpect(status().isOk())
            .andReturn().getResponse().getContentAsString();
        return objectMapper.readTree(response);
    }

    @Test
    @DisplayName("Valid admin credentials return an access+refresh token pair")
    void loginSuccessReturnsTokenPair() throws Exception {
        JsonNode tokens = login("admin", "ChangeMe123!");

        assertThat(tokens.get("accessToken").asText()).isNotBlank();
        assertThat(tokens.get("refreshToken").asText()).isNotBlank();
        assertThat(tokens.get("tokenType").asText()).isEqualTo("Bearer");
        assertThat(tokens.get("roles").toString()).contains("ROLE_ADMIN");
    }

    @Test
    @DisplayName("Wrong password is rejected with 401")
    void loginWithWrongPasswordReturns401() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"admin\",\"password\":\"wrong-password\"}"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Unknown username is rejected with 401")
    void loginWithUnknownUserReturns401() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"nobody\",\"password\":\"whatever\"}"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Protected endpoint requires a bearer token")
    void meWithoutTokenReturns401() throws Exception {
        mockMvc.perform(get("/api/v1/auth/me"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Valid access token returns the user profile")
    void meWithTokenReturnsProfile() throws Exception {
        String accessToken = login("admin", "ChangeMe123!").get("accessToken").asText();

        mockMvc.perform(get("/api/v1/auth/me")
                .header("Authorization", "Bearer " + accessToken))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.username").value("admin"))
            .andExpect(jsonPath("$.roles[0]").value("ROLE_ADMIN"));
    }

    @Test
    @DisplayName("Garbage bearer token is rejected")
    void meWithInvalidTokenReturns401() throws Exception {
        mockMvc.perform(get("/api/v1/auth/me")
                .header("Authorization", "Bearer not-a-real-token"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Refresh token issues a fresh token pair")
    void refreshRotatesTokenPair() throws Exception {
        JsonNode login = login("admin", "ChangeMe123!");
        String refreshToken = login.get("refreshToken").asText();

        // Wait past the 1-second iat boundary so the rotated access token is
        // guaranteed to differ from the original (JWTs have no jti claim).
        Thread.sleep(1100);

        String response = mockMvc.perform(post("/api/v1/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"refreshToken\":\"" + refreshToken + "\"}"))
            .andExpect(status().isOk())
            .andReturn().getResponse().getContentAsString();

        JsonNode rotated = objectMapper.readTree(response);
        assertThat(rotated.get("accessToken").asText()).isNotBlank();
        assertThat(rotated.get("accessToken").asText())
            .isNotEqualTo(login.get("accessToken").asText());
    }

    @Test
    @DisplayName("Refresh with a tampered token is rejected")
    void refreshWithBadTokenReturns401() throws Exception {
        mockMvc.perform(post("/api/v1/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"refreshToken\":\"tampered.token.value\"}"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Admin ingest endpoint rejects anonymous callers")
    void ingestAnonymousReturns401() throws Exception {
        mockMvc.perform(post("/api/v1/admin/ingest")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"entries\":[{\"clientIp\":\"1.1.1.1\",\"method\":\"GET\",\"uri\":\"/x\",\"statusCode\":403}]}"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Analyst role is forbidden from the admin ingest endpoint")
    void ingestAsAnalystReturns403() throws Exception {
        String accessToken = login("analyst_it", "AnalystPass123!").get("accessToken").asText();

        mockMvc.perform(post("/api/v1/admin/ingest")
                .header("Authorization", "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"entries\":[{\"clientIp\":\"1.1.1.1\",\"method\":\"GET\",\"uri\":\"/x\",\"statusCode\":403}]}"))
            .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("Admin can ingest WAF log entries and gets a summary")
    void ingestAsAdminSucceeds() throws Exception {
        String accessToken = login("admin", "ChangeMe123!").get("accessToken").asText();

        mockMvc.perform(post("/api/v1/admin/ingest")
                .header("Authorization", "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"source\":\"integration-test\",\"filename\":\"waf.log\",\"entries\":[" +
                    "{\"clientIp\":\"203.0.113.42\",\"method\":\"GET\",\"uri\":\"/search\",\"queryString\":\"q=' OR 1=1--\",\"statusCode\":403}," +
                    "{\"clientIp\":\"203.0.113.43\",\"method\":\"GET\",\"uri\":\"/health\",\"statusCode\":200}" +
                    "]}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.received").value(2))
            .andExpect(jsonPath("$.persisted").value(2))
            .andExpect(jsonPath("$.failed").value(0));
    }

    @Test
    @DisplayName("Invalid ingest body is rejected with 400 before persisting")
    void ingestWithEmptyEntriesReturns400() throws Exception {
        String accessToken = login("admin", "ChangeMe123!").get("accessToken").asText();

        mockMvc.perform(post("/api/v1/admin/ingest")
                .header("Authorization", "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"entries\":[]}"))
            .andExpect(status().isBadRequest());
    }
}

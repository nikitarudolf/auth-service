package com.innowise.auth_service.integration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.innowise.auth_service.TestJwtConfiguration;
import com.innowise.auth_service.TestcontainersConfiguration;
import com.innowise.auth_service.config.AdminProperties;
import com.innowise.auth_service.dto.LoginRequest;
import com.innowise.auth_service.dto.RegisterRequest;
import com.innowise.auth_service.dto.TokenRequest;
import com.innowise.auth_service.dto.TokenResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, TestJwtConfiguration.class})
class AuthControllerIntegrationTest {

    private static final String EMAIL = "ivan@example.com";
    private static final String PASSWORD = "password123";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private AdminProperties adminProperties;

    @BeforeEach
    void cleanUp() {
        jdbcTemplate.execute("DELETE FROM user_credentials WHERE role <> 'ADMIN'");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/actuator/health/liveness", "/actuator/health/readiness"})
    void healthProbe_shouldReturn200WithoutToken(String path) throws Exception {
        mockMvc.perform(get(path))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/actuator/health", "/actuator/info", "/actuator/health/liveness/extra"})
    void otherActuatorPaths_shouldRequireAuthentication(String path) throws Exception {
        mockMvc.perform(get(path))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void register_shouldReturn201WithTokensAndStoreHashedPassword() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RegisterRequest(EMAIL, PASSWORD))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.accessToken").isString())
                .andExpect(jsonPath("$.refreshToken").isString())
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist());

        String passwordHash = jdbcTemplate.queryForObject(
                "SELECT password_hash FROM user_credentials WHERE email = ?", String.class, EMAIL);
        assertThat(passwordHash).isNotEqualTo(PASSWORD).startsWith("$2");
    }

    @Test
    void register_shouldReturnAccessTokenOfCreatedUser() throws Exception {
        String json = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RegisterRequest(EMAIL, PASSWORD))))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        TokenResponse tokens = objectMapper.readValue(json, TokenResponse.class);
        Long userId = jdbcTemplate.queryForObject(
                "SELECT id FROM user_credentials WHERE email = ?", Long.class, EMAIL);

        mockMvc.perform(post("/api/v1/auth/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new TokenRequest(tokens.accessToken()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(userId))
                .andExpect(jsonPath("$.role").value("USER"));
    }

    @Test
    void register_shouldReturn409_whenEmailAlreadyExists() throws Exception {
        register(EMAIL, PASSWORD);

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RegisterRequest(EMAIL, PASSWORD))))
                .andExpect(status().isConflict());
    }

    @Test
    void register_shouldReturn400_whenRequestIsInvalid() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RegisterRequest("not-an-email", "123"))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.email").exists())
                .andExpect(jsonPath("$.errors.password").exists());
    }

    @Test
    void login_shouldReturnTokens_whenCredentialsAreValid() throws Exception {
        register(EMAIL, PASSWORD);

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest(EMAIL, PASSWORD))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty());
    }

    @Test
    void login_shouldReturn401_whenPasswordIsWrong() throws Exception {
        register(EMAIL, PASSWORD);

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest(EMAIL, "wrong-password"))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Invalid email or password"));
    }

    @Test
    void validate_shouldReturnUserIdAndRole_whenAccessTokenIsValid() throws Exception {
        register(EMAIL, PASSWORD);
        TokenResponse tokens = login(EMAIL, PASSWORD);

        mockMvc.perform(post("/api/v1/auth/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new TokenRequest(tokens.accessToken()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").isNumber())
                .andExpect(jsonPath("$.role").value("USER"));
    }

    @Test
    void validate_shouldReturnAdminRole_forInitialAdmin() throws Exception {
        TokenResponse tokens = login(adminProperties.email(), adminProperties.password());

        mockMvc.perform(post("/api/v1/auth/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new TokenRequest(tokens.accessToken()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ADMIN"));
    }

    @Test
    void validate_shouldReturn401_whenRefreshTokenIsUsed() throws Exception {
        register(EMAIL, PASSWORD);
        TokenResponse tokens = login(EMAIL, PASSWORD);

        mockMvc.perform(post("/api/v1/auth/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new TokenRequest(tokens.refreshToken()))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Invalid or expired token"));
    }

    @Test
    void refresh_shouldReturnNewTokens_whenRefreshTokenIsValid() throws Exception {
        register(EMAIL, PASSWORD);
        TokenResponse tokens = login(EMAIL, PASSWORD);

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new TokenRequest(tokens.refreshToken()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty());
    }

    @Test
    void refresh_shouldReturn401_whenAccessTokenIsUsed() throws Exception {
        register(EMAIL, PASSWORD);
        TokenResponse tokens = login(EMAIL, PASSWORD);

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new TokenRequest(tokens.accessToken()))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void delete_shouldReturn204AndRemoveCredentials_whenAccessTokenIsValid() throws Exception {
        register(EMAIL, PASSWORD);
        TokenResponse tokens = login(EMAIL, PASSWORD);

        mockMvc.perform(delete("/api/v1/auth/credentials")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokens.accessToken()))
                .andExpect(status().isNoContent());

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest(EMAIL, PASSWORD))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void delete_shouldReturn401_whenRefreshTokenIsUsed() throws Exception {
        register(EMAIL, PASSWORD);
        TokenResponse tokens = login(EMAIL, PASSWORD);

        mockMvc.perform(delete("/api/v1/auth/credentials")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokens.refreshToken()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void delete_shouldReturn403AndKeepAdmin_whenUserIsAdmin() throws Exception {
        TokenResponse tokens = login(adminProperties.email(), adminProperties.password());

        mockMvc.perform(delete("/api/v1/auth/credentials")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokens.accessToken()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.detail").value("Admin account cannot be deleted"));

        login(adminProperties.email(), adminProperties.password());
    }

    @Test
    void delete_shouldReturn400_whenAuthorizationHeaderIsMissing() throws Exception {
        mockMvc.perform(delete("/api/v1/auth/credentials"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void unknownEndpoint_shouldReturn401() throws Exception {
        mockMvc.perform(get("/api/v1/unknown"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Authentication required"));
    }

    private void register(String email, String password) throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RegisterRequest(email, password))))
                .andExpect(status().isCreated());
    }

    private TokenResponse login(String email, String password) throws Exception {
        String json = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest(email, password))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return objectMapper.readValue(json, TokenResponse.class);
    }
}

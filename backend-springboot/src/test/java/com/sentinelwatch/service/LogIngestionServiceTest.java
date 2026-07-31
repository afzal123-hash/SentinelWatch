package com.sentinelwatch.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

public class LogIngestionServiceTest {

    private LogIngestionService service;

    @BeforeEach
    void setUp() {
        service = new LogIngestionService();
    }

    @Test
    @DisplayName("Should correctly classify SQL Injection payload as CRITICAL severity")
    void testSqlInjectionClassification() {
        String uri = "/api/v1/auth/login";
        String queryString = "";
        String body = "{\"username\":\"admin' OR 1=1--\",\"password\":\"123\"}";

        var result = service.classifyPayload(uri, queryString, body);

        assertEquals("SQLi", result.attackCategory());
        assertEquals("CRITICAL", result.severity());
        assertTrue(result.riskScore() >= 90);
        assertFalse(result.matchedRules().isEmpty());
    }

    @Test
    @DisplayName("Should correctly classify Cross-Site Scripting (XSS) payload")
    void testXssClassification() {
        String uri = "/search";
        String queryString = "q=<script>alert('xss')</script>";
        String body = "";

        var result = service.classifyPayload(uri, queryString, body);

        assertEquals("XSS", result.attackCategory());
        assertEquals("CRITICAL", result.severity());
        assertTrue(result.riskScore() >= 90);
        assertEquals("Cross-Site Scripting (Script Tag / JS URI)", result.attackType());
        assertEquals("T1059.007", result.mitreTechnique());
    }

    @Test
    @DisplayName("Should classify benign traffic as BENIGN severity with score 0")
    void testBenignTrafficClassification() {
        String uri = "/api/v1/products";
        String queryString = "category=electronics&page=1";
        String body = "";

        var result = service.classifyPayload(uri, queryString, body);

        assertEquals("Benign", result.attackCategory());
        assertEquals("BENIGN", result.severity());
        assertEquals(0, result.riskScore());
        assertTrue(result.matchedRules().isEmpty());
    }

    @Test
    @DisplayName("Should classify XXE payload as Path Traversal with XXE attack type")
    void testXxeClassification() {
        String uri = "/api/parse";
        String body = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>";

        var result = service.classifyPayload(uri, "", body);

        assertEquals("Path Traversal", result.attackCategory());
        assertEquals("CRITICAL", result.severity());
        assertTrue(result.attackType().startsWith("XXE"));
        assertEquals("930200", result.ruleDetails().get(0).ruleId());
    }

    @Test
    @DisplayName("Should classify CRLF injection payload")
    void testCrlfClassification() {
        String query = "next=%0d%0aSet-Cookie:admin=true";

        var result = service.classifyPayload("/redirect", query, "");

        assertEquals("Command Injection", result.attackCategory());
        assertTrue(result.attackType().startsWith("CRLF Injection"));
    }

    @Test
    @DisplayName("Should classify deserialization payload")
    void testDeserializationClassification() {
        String body = "{\"data\":\"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==\"}";

        var result = service.classifyPayload("/api/deserialize", "", body);

        assertEquals("Command Injection", result.attackCategory());
        assertTrue(result.attackType().startsWith("Deserialization"));
    }

    @Test
    @DisplayName("Should classify web shell request")
    void testWebShellClassification() {
        String uri = "/uploads/c99.php";

        var result = service.classifyPayload(uri, "", "");

        assertEquals("Command Injection", result.attackCategory());
        assertTrue(result.attackType().startsWith("Web Shell"));
    }
}

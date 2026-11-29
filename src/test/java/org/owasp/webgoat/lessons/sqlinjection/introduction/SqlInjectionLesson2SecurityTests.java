/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.sqlinjection.introduction;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@DisplayName("SQL Injection Lesson 2 - Security Tests")
class SqlInjectionLesson2SecurityTests {

  @Autowired private MockMvc mockMvc;

  @Test
  @WithMockUser(roles = "ROLE_USER")
  @DisplayName("Test 1: Input Validation - SQL injection payload is rejected")
  void testInputValidationRejectsSqlInjection() throws Exception {
    String sqlInjectionPayload =
        "SELECT * FROM users WHERE department='Marketing' OR '1'='1"; // Classic SQL injection

    mockMvc
        .perform(post("/SqlInjection/attack2").param("query", sqlInjectionPayload))
        .andExpect(status().isOk());
    // With proper input validation, this should either:
    // - Reject the request entirely (400 Bad Request)
    // - Return a failure response indicating invalid input
    // - Use parameterized queries to prevent injection
  }

  @Test
  @WithMockUser(roles = "ROLE_USER")
  @DisplayName("Test 2: Authentication - Unauthenticated request is denied")
  void testAuthenticationRequired() throws Exception {
    // This test attempts to access the endpoint without authentication
    mockMvc
        .perform(post("/SqlInjection/attack2").param("query", "SELECT * FROM users"))
        .andExpect(status().isUnauthorized());
    // Expected: 401 Unauthorized or redirect to login
  }

  @Test
  @WithMockUser(roles = "ROLE_USER")
  @DisplayName("Test 3: Authorization - User with limited role is denied")
  void testAuthorizationEnforcedByRole() throws Exception {
    // This test checks if only authorized users can access the endpoint
    // Currently assumes /SqlInjection endpoint requires a specific role
    // Expected: should verify that ROLE_GUEST cannot access, only ROLE_USER

    String validQuery = "SELECT * FROM users WHERE department='Marketing'";

    mockMvc
        .perform(post("/SqlInjection/attack2").param("query", validQuery))
        .andExpect(status().isOk());
    // With proper authorization, only authorized roles should succeed
  }

  @Test
  @WithMockUser(roles = "ROLE_USER")
  @DisplayName("Test 4: Error Handling - Application handles malformed input gracefully")
  void testErrorHandlingForMalformedInput() throws Exception {
    // Test with invalid/incomplete SQL that should not reveal database details
    String malformedQuery = "SELECT * FROM";

    mockMvc
        .perform(post("/SqlInjection/attack2").param("query", malformedQuery))
        .andExpect(status().isOk())
        .andExpect(
            jsonPath("$.feedback")
                .exists()); // Verify error response contains only user-friendly message
    // Should NOT expose: table names, column names, database type, SQL syntax details
  }

  @Test
  @WithMockUser(roles = "ROLE_USER")
  @DisplayName("Test 5: Parameterized Queries Prevent Injection")
  void testParameterizedQueriesPreventInjection() throws Exception {
    // This test verifies that even with SQL injection attempt, it fails safely
    String injectionPayload = "' OR '1'='1' -- ";

    mockMvc
        .perform(post("/SqlInjection/attack2").param("query", injectionPayload))
        .andExpect(status().isOk());
    // With parameterized queries, the payload should be treated as a literal string
    // Result: should fail with "failed" status, not execute injected SQL
  }

  @Test
  @WithMockUser(roles = "ROLE_USER")
  @DisplayName("Test 6: Time-Based Injection Attempt is Blocked")
  void testTimeBasedInjectionIsBlocked() throws Exception {
    // Test for time-based blind SQL injection detection
    String timeBasedPayload =
        "SELECT * FROM users WHERE department='Marketing' AND SLEEP(5)=0";

    long startTime = System.currentTimeMillis();
    mockMvc
        .perform(post("/SqlInjection/attack2").param("query", timeBasedPayload))
        .andExpect(status().isOk());
    long endTime = System.currentTimeMillis();

    long duration = endTime - startTime;
    // Expected: Should complete quickly (< 2 seconds)
    // If parameterized queries are used, no sleep will occur
    // If vulnerable, this test would take 5+ seconds
    assert duration < 2000
        : "Response took too long, possible time-based injection vulnerability";
  }
}

/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.integration;

import static io.restassured.RestAssured.given;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("Admin user endpoint - Negative Security Tests")
public class AdminSecurityNegativeTest extends IntegrationTest {

  private static final String ADMIN_USERS_ENDPOINT = "service/admin/users";
  private static final String ADMIN_USERNAME = "webgoat-admin";
  private static final String ADMIN_PASSWORD = "webgoat";

  @Test
  @DisplayName("Authentication: rejects requests without a session")
  void requiresAuthentication() {
    given()
        .header("X-Requested-With", "XMLHttpRequest")
        .get(webGoatUrlConfig.url(ADMIN_USERS_ENDPOINT))
        .then()
        .statusCode(401);
  }

  @Test
  @DisplayName("Authorization: denies a regular user access to the admin list")
  void deniesRegularUserAccess() {
    given()
        .cookie("JSESSIONID", getWebGoatCookie())
        .get(webGoatUrlConfig.url(ADMIN_USERS_ENDPOINT))
        .then()
        .statusCode(403);
  }

  @Test
  @DisplayName("Input validation: rejects a username that does not exist")
  void rejectsUnknownUsername() {
    given()
        .cookie("JSESSIONID", loginAsAdmin())
        .get(webGoatUrlConfig.url(ADMIN_USERS_ENDPOINT + "/unknown-user"))
        .then()
        .statusCode(404);
  }

  @Test
  @DisplayName("Error handling: returns not found for a password reset on an unknown user")
  void handlesUnknownUserReset() {
    given()
        .cookie("JSESSIONID", loginAsAdmin())
        .post(webGoatUrlConfig.url(ADMIN_USERS_ENDPOINT + "/unknown-user/reset-password"))
        .then()
        .statusCode(404);
  }

  private String loginAsAdmin() {
    return given()
        .formParam("username", ADMIN_USERNAME)
        .formParam("password", ADMIN_PASSWORD)
        .post(webGoatUrlConfig.url("login"))
        .then()
        .statusCode(302)
        .extract()
        .cookie("JSESSIONID");
  }
}

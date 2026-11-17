/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthServiceTest {

    @Test
    void passwordHasherMatchesCorrectAndRejectsWrongPassword() {
        String stored = PasswordHasher.hash("s3cret");
        assertTrue(stored.startsWith("pbkdf2$"));
        assertTrue(PasswordHasher.matches("s3cret", stored));
        assertFalse(PasswordHasher.matches("wrong", stored));
    }

    @Test
    void passwordHasherRejectsMalformedStoredValue() {
        assertFalse(PasswordHasher.matches("pw", null));
        assertFalse(PasswordHasher.matches(null, "pbkdf2$1$c2FsdA==$aGFzaA=="));
        assertFalse(PasswordHasher.matches("pw", "not-a-pbkdf2-hash"));
        assertFalse(PasswordHasher.matches("pw", "pbkdf2$bad$format"));
        assertFalse(PasswordHasher.matches("pw", "pbkdf2$1000$!!!invalid-base64!!!$aGFzaA=="));
    }

    @Test
    void hashIsSaltedDifferentlyEachTime() {
        String h1 = PasswordHasher.hash("same");
        String h2 = PasswordHasher.hash("same");
        assertFalse(h1.equals(h2), "相同密码两次哈希应因随机盐而不同");
        assertTrue(PasswordHasher.matches("same", h1));
        assertTrue(PasswordHasher.matches("same", h2));
    }

    @Test
    void loginSucceedsWithValidCredentials() {
        AuthService auth = new AuthService("admin", "admin-pw");
        AuthService.Session session = auth.login("admin", "admin-pw");
        assertNotNull(session);
        assertEquals("admin", session.username());
        assertFalse(session.token().isBlank());
        assertTrue(session.expiresAtEpochMs() > System.currentTimeMillis());
        assertEquals(1, auth.activeSessions());
    }

    @Test
    void loginFailsWithWrongPasswordOrUsername() {
        AuthService auth = new AuthService("admin", "admin-pw");
        assertNull(auth.login("admin", "wrong-pw"));
        assertNull(auth.login("root", "admin-pw"));
        assertNull(auth.login(null, "admin-pw"));
        assertEquals(0, auth.activeSessions());
    }

    @Test
    void validateAcceptsIssuedTokenAndRejectsUnknownOrBlank() {
        AuthService auth = new AuthService("admin", "admin-pw");
        AuthService.Session session = auth.login("admin", "admin-pw");
        assertNotNull(auth.validate(session.token()));
        assertNull(auth.validate("unknown-token"));
        assertNull(auth.validate(""));
        assertNull(auth.validate(null));
    }

    @Test
    void logoutRemovesSessionSoTokenNoLongerValidates() {
        AuthService auth = new AuthService("admin", "admin-pw");
        AuthService.Session session = auth.login("admin", "admin-pw");
        assertTrue(auth.logout(session.token()));
        assertNull(auth.validate(session.token()));
        assertFalse(auth.logout(session.token()));
        assertEquals(0, auth.activeSessions());
    }

    @Test
    void expiredSessionIsRejectedAndPurged() throws InterruptedException {
        AuthService auth = new AuthService("admin", PasswordHasher.hash("pw"), 1);
        AuthService.Session session = auth.login("admin", "pw");
        assertNotNull(session);
        Thread.sleep(5);
        assertNull(auth.validate(session.token()));
        assertEquals(0, auth.activeSessions());
    }

    @Test
    void multipleSessionsAreIndependent() {
        AuthService auth = new AuthService("admin", "pw");
        AuthService.Session s1 = auth.login("admin", "pw");
        AuthService.Session s2 = auth.login("admin", "pw");
        assertFalse(s1.token().equals(s2.token()));
        assertEquals(2, auth.activeSessions());
        auth.logout(s1.token());
        assertNotNull(auth.validate(s2.token()));
        assertEquals(1, auth.activeSessions());
    }
}
/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.auth;

import com.example.dns.config.DnsConfigManager;
import com.example.dns.storage.SqlitePersistenceService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-2 / H6：口令过期与策略对既有 Session/Token 的复验（仅 {@code level2Enabled=true} 生效）：
 * <ol>
 *   <li>Session：会话过期/空闲之外增加口令有效期复验——正常态会话（pcr=false）口令过期
 *       或历史快照（0）一律拒绝并移除；引导改密会话（pcr=true）豁免（防 401/409 死锁，
 *       由既有 enforcePasswordChange 409 闸门限制在改密白名单）；</li>
 *   <li>{@code lastPasswordChange=0}：合规开启时首次登录成功瞬间种子化基准时间
 *       （一生一次，宽限期一次）；合规关闭时不写库、0 永远是 0；</li>
 *   <li>Token：所属用户口令过 90 天有效期 → 鉴权失败（HTTP 401 链路）；关闭时回归历史；</li>
 *   <li>改密成功后 {@code clearPasswordChangeRequired} 同步刷新口令过期快照，
 *       过期引导会话改密后恢复常态。</li>
 * </ol>
 */
class PasswordExpiryRevalidationTest {

    private static final long HOUR_MS = 3_600_000L;

    @TempDir
    Path tempDir;

    private SqlitePersistenceService persistence;
    private DnsConfigManager level2Config;
    private DnsConfigManager legacyConfig;

    @BeforeEach
    void setUp() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("h6.db"))
                .cleanupOnStartup(false)
                .open();
        level2Config = loadConfig(true);
        legacyConfig = loadConfig(false);
    }

    @AfterEach
    void tearDown() {
        if (persistence != null) {
            persistence.close();
            persistence = null;
        }
    }

    private DnsConfigManager loadConfig(boolean level2) throws Exception {
        Path cfg = tempDir.resolve("config-" + level2 + "-" + System.nanoTime() + ".yaml");
        String tls = level2 ? "  tls:\n    terminatedByProxy: true\n" : "";
        String compliance = level2 ? "compliance:\n  level2Enabled: true\n" : "";
        Files.writeString(cfg, """
                web:
                  bindAddress: 127.0.0.1
                  adminUsername: admin
                  adminPassword: admin
                %slogging:
                  queryLogEnabled: true
                %s""".formatted(tls, compliance), StandardCharsets.UTF_8);
        DnsConfigManager manager = DnsConfigManager.fromFiles(cfg);
        manager.load();
        return manager;
    }

    /** 构造登录期 AuthService：桩 verifier 直接给出口令过期快照与强制改密标志。 */
    private AuthService authWithSnapshot(boolean level2, boolean mustChange,
                                         long passwordExpiresAtMs) {
        AuthService auth = new AuthService("admin", "admin");
        auth.setComplianceProvider(() -> level2);
        auth.useCredentialVerifier((u, p) -> new CredentialVerifier.Verified(
                u, "SUPER_ADMIN", mustChange, passwordExpiresAtMs));
        return auth;
    }

    /** 直接改写行内口令基准（模拟迁移前 0 / 历史过期时间；测试专用，绕过业务写入口）。 */
    private void setUserLastPasswordChange(String username, long atEpochMs) throws Exception {
        try (java.sql.Connection conn = DriverManager.getConnection(
                     "jdbc:sqlite:" + tempDir.resolve("h6.db"));
             Statement stmt = conn.createStatement()) {
            stmt.executeUpdate("UPDATE sys_users SET last_password_change = " + atEpochMs
                    + " WHERE username = '" + username + "'");
        }
    }

    // ===================== A. Session 复验 =====================

    @Test
    @DisplayName("合规开：口令过期的正常态会话（pcr=false）被拒并移除")
    void expiredSessionRejectedWhenLevel2On() {
        long now = System.currentTimeMillis();
        AuthService auth = authWithSnapshot(true, false, now - 1_000L);
        AuthService.Session session = auth.login("admin", "admin");
        assertNotNull(session, "登录本身必须成功（过期在 validate 层拒绝）");
        assertNull(auth.validate(session.token()),
                "口令已过期的会话必须在 validate 被拒（401 链路）");
        assertNull(auth.validate(session.token()), "被拒会话必须已从会话表移除");
    }

    @Test
    @DisplayName("合规开：口令未过期会话正常放行，滑动过期透传口令快照")
    void validSessionAcceptedAndSnapshotPreserved() {
        long now = System.currentTimeMillis();
        AuthService auth = authWithSnapshot(true, false, now + HOUR_MS);
        auth.setIdleTimeoutMillis(60_000L);
        AuthService.Session session = auth.login("admin", "admin");
        AuthService.Session validated = auth.validate(session.token());
        assertNotNull(validated, "未过期会话必须放行");
        assertTrue(validated.passwordExpiresAtMs() > System.currentTimeMillis(),
                "滑动过期重建必须透传口令过期快照");
        assertNotNull(auth.validate(session.token()), "持续有效");
    }

    @Test
    @DisplayName("合规关：完全回归历史行为——不复验口令有效期（0 与过期值均放行）")
    void level2OffNeverRevalidatesPasswordAge() {
        long now = System.currentTimeMillis();
        AuthService historical = authWithSnapshot(false, false, 0L);
        AuthService.Session old = historical.login("admin", "admin");
        assertNotNull(historical.validate(old.token()),
                "合规关闭时历史会话（快照 0）必须放行");

        AuthService aged = authWithSnapshot(false, false, now - 365 * 24 * HOUR_MS);
        AuthService.Session stale = aged.login("admin", "admin");
        assertNotNull(aged.validate(stale.token()),
                "合规关闭时即使快照早已过期也必须放行（历史契约）");
    }

    @Test
    @DisplayName("合规开：历史会话（快照 0）被拒——热开合规后须重新登录接受策略评估")
    void historicalSessionRejectedAfterRuntimeEnable() {
        AuthService auth = authWithSnapshot(true, false, 0L);
        AuthService.Session legacy = auth.login("admin", "admin");
        assertNotNull(legacy, "前置：历史会话已建立");
        assertNull(auth.validate(legacy.token()),
                "合规开启后快照 0 的历史会话必须拒绝并要求重新登录（H6 现状3）");
    }

    @Test
    @DisplayName("合规开：引导改密会话（pcr=true）豁免过期拒绝，改密刷新快照后恢复常态")
    void changeRequiredSessionReachesFlowThenRestoredAfterChange() {
        long expired = System.currentTimeMillis() - 1_000L;
        AuthService auth = authWithSnapshot(true, true, expired);
        AuthService.Session session = auth.login("admin", "admin");
        assertNotNull(auth.validate(session.token()),
                "pcr=true 会话必须放行至 409 改密白名单（否则过期用户改密死锁）");

        // 模拟改密成功：clearPasswordChangeRequired 清标志并刷新口令过期快照
        auth.clearPasswordChangeRequired(session.token());
        AuthService.Session afterChange = auth.validate(session.token());
        assertNotNull(afterChange, "改密刷新后会话必须恢复常态");
        assertFalse(afterChange.passwordChangeRequired(), "强制改密标志必须已清除");
        assertTrue(afterChange.passwordExpiresAtMs() > System.currentTimeMillis(),
                "改密后口令过期快照必须刷新为 now+90d");
    }

    // ===================== B. lastPasswordChange=0 种子化与 Token 复验 =====================

    @Test
    @DisplayName("合规开：lastPasswordChange=0 用户首登成功即种子化基准时间（一生一次）")
    void seedZeroBaselineOnFirstLoginWhenLevel2On() throws Exception {
        UserService users = new UserService(persistence.userStore(), null, level2Config);
        long userId = users.createUser("admin", "seed-user", "Str0ng!Passw0rd",
                "VIEWER", false);
        setUserLastPasswordChange("seed-user", 0L);
        assertTrue(persistence.userStore().findByUsername("seed-user")
                        .lastPasswordChange() == 0L,
                "前置条件：行内基准必须为 0（模拟迁移前用户）");

        long before = System.currentTimeMillis();
        CredentialVerifier.Verified verified = users.verify("seed-user", "Str0ng!Passw0rd");
        assertNotNull(verified, "首登必须成功（宽限期一次，不因 0 被拒）");
        long seeded = persistence.userStore().findByUsername("seed-user")
                .lastPasswordChange();
        assertTrue(seeded >= before, "首登成功后基准必须被种子化为当前时间: " + seeded);
        assertTrue(verified.passwordExpiresAtMs() == seeded + PasswordPolicy.MAX_AGE_MS,
                "会话快照必须为种子时间 + 90d: " + verified.passwordExpiresAtMs());

        // 再次登录：基准已知，不重复写入（幂等）
        users.verify("seed-user", "Str0ng!Passw0rd");
        assertTrue(persistence.userStore().findByUsername("seed-user")
                        .lastPasswordChange() == seeded,
                "种子化必须幂等（第二次登录不得覆盖基准）");
        assertTrue(userId > 0);
    }

    @Test
    @DisplayName("合规关：lastPasswordChange=0 不写库、快照 0（历史回归）")
    void level2OffNeverSeedsBaseline() throws Exception {
        UserService users = new UserService(persistence.userStore(), null, legacyConfig);
        users.createUser("admin", "legacy-user", "Str0ng!Passw0rd", "VIEWER", false);
        setUserLastPasswordChange("legacy-user", 0L);

        CredentialVerifier.Verified verified = users.verify("legacy-user", "Str0ng!Passw0rd");
        assertNotNull(verified, "合规关闭时登录必须成功");
        assertTrue(persistence.userStore().findByUsername("legacy-user")
                        .lastPasswordChange() == 0L,
                "合规关闭时不得写入基准（0 保持历史状态）");
        assertTrue(verified.passwordExpiresAtMs() == 0L,
                "合规关闭时会话快照必须为 0（不参与复验）");
    }

    @Test
    @DisplayName("合规开：所属用户口令过期 → Token 鉴权失败；关闭回归历史放行")
    void tokenRejectedOnlyWhenPasswordExpiredAndLevel2On() throws Exception {
        UserService usersOn = new UserService(persistence.userStore(), null, level2Config);
        long userId = usersOn.createUser("admin", "aged-user", "Str0ng!Passw0rd",
                "VIEWER", false);
        // 口令 91 天前修改（> 90 天有效期）
        setUserLastPasswordChange("aged-user",
                System.currentTimeMillis() - 91 * 24 * HOUR_MS);
        String plaintext = TokenCrypto.generatePlaintext();
        persistence.userStore().insertToken(userId, "aged-token",
                TokenCrypto.sha256Hex(plaintext), 0L);

        assertNull(usersOn.verify(plaintext),
                "合规开 + 口令过期：Token 必须鉴权失败（→ HTTP 401）");

        UserService usersOff = new UserService(persistence.userStore(), null, legacyConfig);
        assertNotNull(usersOff.verify(plaintext),
                "合规关闭：同一 Token 必须回归历史放行（不复验口令有效期）");
    }

    @Test
    @DisplayName("合规开：lastPasswordChange=0 的 Token 用户按宽限放行（首登前未知）")
    void tokenAcceptedWhileBaselineUnknownEvenWhenLevel2On() throws Exception {
        UserService users = new UserService(persistence.userStore(), null, level2Config);
        long userId = users.createUser("admin", "zero-user", "Str0ng!Passw0rd",
                "VIEWER", false);
        setUserLastPasswordChange("zero-user", 0L);
        String plaintext = TokenCrypto.generatePlaintext();
        persistence.userStore().insertToken(userId, "zero-token",
                TokenCrypto.sha256Hex(plaintext), 0L);

        assertNotNull(users.verify(plaintext),
                "基准未知（0）时 Token 按宽限放行——与 Session 首登种子化语义一致");
    }

}
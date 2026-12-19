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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * P1-7 / P1-3：会话空闲滑动过期（空闲 15 分钟，绝对 8h 不变）。
 * <p>机制（idle 判定/滑动续期/purge 联动/level2 门控）P0 已建成并默认 15 分钟生效，
 * 本轮补齐：可注入时间源（本测试<b>零 sleep</b>）、时钟回拨 fail-closed、
 * 续期绝不突破绝对上限、合规关闭逐字节回归。</p>
 * <ul>
 *   <li>空闲失效：{@code now - lastAccess > 15min} 或回拨（{@code now < lastAccess}）
 *       → validate 拒 + 会话移除；恰满 15 分钟（等号）按严格大于仍宽限一次；</li>
 *   <li>滑动续期：每次有效请求刷新 lastAccess——持续活跃 28 分钟会话存活；</li>
 *   <li>绝对上限：续期只动 lastAccess，{@code expiresAt}（登录 +8h 固定）到点必失效，
 *       等价 {@code min(now+idle, absolute)} 语义；</li>
 *   <li>Token 通道：每次经 ApiTokenVerifier 新建快照会话，不受空闲维度影响；</li>
 *   <li>合规关闭 / idleTimeoutMs=0：不判定不刷新不 fail-closed（历史逐字节）。</li>
 * </ul>
 */
class SessionIdleTimeoutTest {

    /** 步进假时钟（epoch 毫秒）。 */
    private static final class FakeClock extends AtomicLong
            implements java.util.function.LongSupplier {

        FakeClock(long start) {
            super.set(start);
        }

        void advance(long millis) {
            addAndGet(millis);
        }

        void rewind(long millis) {
            addAndGet(-millis);
        }

        @Override
        public long getAsLong() {
            return get();
        }
    }

    private static final long START_EPOCH_MS = 1_700_000_000_000L;
    private static final long MINUTE = 60_000L;

    /** 合规开启 + 步进时钟的多用户 AuthService（verifier 桩口令任意通过，快照给未来基准）。 */
    private static AuthService level2Auth(FakeClock clock) {
        AuthService auth = new AuthService("admin", "admin");
        auth.setClock(clock);
        auth.setComplianceProvider(() -> true);
        auth.useCredentialVerifier((u, p) -> new CredentialVerifier.Verified(
                u, "SUPER_ADMIN", false, Long.MAX_VALUE));
        return auth;
    }

    @Test
    @DisplayName("空闲恰满 15 分钟宽限（严格大于），过一点即失效并移除")
    void idleExpiresStrictlyOverFifteenMinutes() {
        FakeClock clock = new FakeClock(START_EPOCH_MS);
        AuthService auth = level2Auth(clock);
        AuthService.Session session = auth.login("admin", "admin");
        assertNotNull(session);
        // 默认空闲阈值即 15 分钟（DEFAULT_IDLE_TIMEOUT_MS）
        clock.advance(15 * MINUTE);
        assertNotNull(auth.validate(session.token()),
                "恰满 15 分钟按严格大于判定仍放行（边界语义锁定）");
        // 上一次 validate 已滑动刷新 lastAccess——回到无活动累计视角：重置会话重验
        FakeClock clock2 = new FakeClock(START_EPOCH_MS);
        AuthService auth2 = level2Auth(clock2);
        AuthService.Session late = auth2.login("admin", "admin");
        clock2.advance(15 * MINUTE + 1L);
        assertNull(auth2.validate(late.token()),
                "空闲 15min+1ms 必须失效（等保会话超时退出）");
        assertNull(auth2.validate(late.token()), "失效会话必须已移除");
    }

    @Test
    @DisplayName("滑动续期：每 14 分钟活跃一次，累计 28 分钟会话持续存活")
    void activityRefreshesIdleWindow() {
        FakeClock clock = new FakeClock(START_EPOCH_MS);
        AuthService auth = level2Auth(clock);
        AuthService.Session session = auth.login("admin", "admin");
        clock.advance(14 * MINUTE);
        AuthService.Session first = auth.validate(session.token());
        assertNotNull(first, "14 分钟活跃必须放行");
        assertEquals(START_EPOCH_MS + 14 * MINUTE, first.lastAccessAtMs(),
                "有效请求必须刷新最近活动时刻（滑动续期）");
        clock.advance(14 * MINUTE);
        assertNotNull(auth.validate(session.token()),
                "距上次活动仅 14 分钟——累计 28 分钟仍必须存活（续期生效）");
    }

    @Test
    @DisplayName("续期绝不突破绝对 8h 上限：持续活跃，过 8h 整仍失效")
    void refreshNeverExtendsAbsoluteEightHours() {
        FakeClock clock = new FakeClock(START_EPOCH_MS);
        AuthService auth = level2Auth(clock);
        AuthService.Session session = auth.login("admin", "admin");
        assertEquals(START_EPOCH_MS + TimeUnit.HOURS.toMillis(8),
                session.expiresAtEpochMs(), "绝对上限固定为登录时刻 +8h");
        // 每分钟活跃一次直到 7h59，再越过 8h
        for (int minute = 1; minute <= 479; minute++) {
            clock.advance(MINUTE);
            assertNotNull(auth.validate(session.token()),
                    "第 " + minute + " 分钟活跃会话不应空闲失效");
        }
        clock.advance(MINUTE + 1L); // 8h + 1ms
        assertNull(auth.validate(session.token()),
                "持续活跃也不得延长绝对过期（min(now+idle,absolute) 语义）");
    }

    @Test
    @DisplayName("时钟回拨 fail-closed：墙钟回拨到上次活动之前即失效，不得带病存活")
    void clockRewindFailsClosed() {
        FakeClock clock = new FakeClock(START_EPOCH_MS);
        AuthService auth = level2Auth(clock);
        AuthService.Session session = auth.login("admin", "admin");
        clock.advance(MINUTE);
        assertNotNull(auth.validate(session.token()), "前置：正常前进有效");
        clock.rewind(60_000L + 1L); // now 落回 lastAccess 之前
        assertNull(auth.validate(session.token()),
                "回拨必须按空闲失效处理（fail-closed，红线 6）");
        assertNull(auth.validate(session.token()), "失效即从会话表移除");
    }

    @Test
    @DisplayName("purgeExpired 同口径：空闲会话被清理，活跃会话不误删")
    void purgeSharesIdleAndRewindSemantics() {
        FakeClock clock = new FakeClock(START_EPOCH_MS);
        AuthService auth = level2Auth(clock);
        AuthService.Session idleOne = auth.login("admin", "admin");
        AuthService.Session activeTwo = auth.login("admin", "admin");
        clock.advance(14 * MINUTE);
        assertNotNull(auth.validate(activeTwo.token()),
                "（内部先 purge）15 分钟内的活跃会话不得被误删，且本次刷新活动时刻");
        clock.advance(12 * MINUTE); // now=+26min：idleOne 间隔 26min>15 超时；activeTwo 距其刷新仅 12min
        assertNull(auth.validate(idleOne.token()), "空闲超时 validate 即失效");
        assertEquals(1, auth.activeSessions(),
                "（内部先 purge 再计数）空闲会话已清理、活跃会话不误删");
    }

    /** 单账号登录（无 verifier）路径同样走注入时钟（时基统一）。 */
    private static AuthService singleAccountAuth(FakeClock clock, boolean level2) {
        AuthService auth = new AuthService("admin", "admin");
        auth.setClock(clock);
        auth.setComplianceProvider(() -> level2);
        return auth;
    }

    @Test
    @DisplayName("合规关闭回归：空闲 1 小时仍有效、回拨也放行（历史逐字节）")
    void level2OffKeepsHistoricalNoIdleExpiry() {
        FakeClock clock = new FakeClock(START_EPOCH_MS);
        AuthService auth = singleAccountAuth(clock, false);
        auth.setIdleTimeoutMillis(1); // 极端值：合规关闭时同样不得生效
        AuthService.Session session = auth.login("admin", "admin");
        clock.advance(TimeUnit.HOURS.toMillis(1));
        assertNotNull(auth.validate(session.token()),
                "合规关闭时空闲维度整体不判定（idle == false 短路），历史行为保留");
        clock.rewind(5 * MINUTE);
        assertNotNull(auth.validate(session.token()),
                "合规关闭时回拨也保持历史放行（fail-closed 仅开关开启维度）");
        clock.advance(TimeUnit.HOURS.toMillis(4)); // 净推进 4h55m（含回拨 -5m），仍在绝对 8h 内
        assertNotNull(auth.validate(session.token()), "绝对 8h 仍按历史唯一生效维度");
        clock.advance(TimeUnit.HOURS.toMillis(3) + 6 * MINUTE);
        // 净推进累计 481m（8h+1m）越过绝对上限：历史语义到期必失效
        assertNull(auth.validate(session.token()),
                "合规关闭时绝对 8h 照常到期失效（历史语义不变）");
    }

    @Test
    @DisplayName("idleTimeoutMs=0（显式关闭）：合规开启也不做空闲判定（配置注入路径）")
    void idleDisabledZeroKeepsSessions() {
        FakeClock clock = new FakeClock(START_EPOCH_MS);
        AuthService auth = level2Auth(clock);
        auth.setIdleTimeoutMillis(0);
        AuthService.Session session = auth.login("admin", "admin");
        clock.advance(6 * TimeUnit.HOURS.toMillis(1));
        assertNotNull(auth.validate(session.token()),
                "idleTimeoutMs=0 关闭空闲维度（仅绝对 8h 生效），与默认 15min 构成可配置两极");
    }

    @Test
    @DisplayName("Token 通道不受空闲影响：1 小时无活动仍复验通过（H2 契约不变）")
    void apiTokenChannelUnaffectedByIdle() {
        FakeClock clock = new FakeClock(START_EPOCH_MS);
        AuthService auth = level2Auth(clock);
        auth.useApiTokenVerifier(rawToken ->
                new ApiTokenVerifier.Resolved("svc", "ADMIN", "device-token", false));
        clock.advance(TimeUnit.HOURS.toMillis(20)); // 远超 15min 空闲窗
        assertNotNull(auth.validate("any-device-token"),
                "Token 每次经 verify 新建快照会话，无空闲状态载体——不受 idle 维度影响");
        // 口令过期/active/expires_at 三维复验仍由 UserService 负责（H6 既有口径，本轮零改动）
    }

    @Test
    @DisplayName("单账号登录初始快照：expiresAt/lastAccess 均取注入时钟（时基统一）")
    void loginUsesInjectedClock() {
        FakeClock clock = new FakeClock(START_EPOCH_MS + TimeUnit.HOURS.toMillis(3));
        AuthService auth = singleAccountAuth(clock, true);
        auth.useCredentialVerifier((u, p) -> new CredentialVerifier.Verified(
                u, "SUPER_ADMIN", false, Long.MAX_VALUE));
        AuthService.Session session = auth.login("admin", "admin");
        long base = START_EPOCH_MS + TimeUnit.HOURS.toMillis(3);
        assertEquals(base + TimeUnit.HOURS.toMillis(8), session.expiresAtEpochMs(),
                "绝对上限基于注入时钟");
        assertEquals(base, session.lastAccessAtMs(), "活动基线基于注入时钟");
        clock.advance(15 * MINUTE + 1L);
        assertNull(auth.validate(session.token()), "推进注入时钟即可构造空闲超时");
    }
}
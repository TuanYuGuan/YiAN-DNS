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

package com.example.dns.proxy.secure;

import io.netty.channel.embedded.EmbeddedChannel;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 绝对存活时间守卫（Netty handler）确定性单元测试：EmbeddedChannel 虚拟时钟
 * 精确推进（无 sleep 轮询、无时序抖动），覆盖 MiMO 二阶修复的核心语义——
 * <ol>
 *   <li>REQUEST 绝对窗口到点强制关闭（连了不发/半截）；</li>
 *   <li>完整帧到达重置 REQUEST 窗口（pipelining 每帧独立绝对时限）；</li>
 *   <li><b>帧间最大允许间隔</b>（MiMO 帧间空洞修复）：REQUEST_COMPLETE 后守卫
 *       绝不取消，重置为帧间窗口——静默超间隔强制断开；</li>
 *   <li>帧间窗口内复用放行并恢复 REQUEST 窗口（正常客户端不受影响）；</li>
 *   <li>连接关闭是唯一真正取消定时任务的路径。</li>
 * </ol>
 */
class AbsoluteTimeoutHandlerTest {

    private static AbsoluteTimeoutHandler handler(long requestMillis, long gapMillis) {
        // guard=null：准入/释放由真实入口（DoT/DoH pipeline）的集成测试覆盖，
        // 本测试聚焦窗口状态机本身
        return new AbsoluteTimeoutHandler("DoT", requestMillis, gapMillis, null);
    }

    @Test
    void absoluteWindowExpiresClosesChannel() {
        EmbeddedChannel channel = new EmbeddedChannel(handler(1_000, 5_000));
        assertTrue(channel.isOpen());
        channel.runScheduledPendingTasks();
        assertTrue(channel.isOpen(), "绝对窗口未到点不得关闭");

        channel.advanceTimeBy(1_000, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertFalse(channel.isOpen(), "绝对窗口到点必须被守卫关闭（连了不发）");
        channel.finishAndReleaseAll();
    }

    @Test
    void completeFrameResetsRequestWindow() {
        EmbeddedChannel channel = new EmbeddedChannel(handler(1_000, 5_000));
        channel.advanceTimeBy(800, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();

        channel.writeInbound(new Object()); // 完整帧：重置 REQUEST 窗口
        channel.advanceTimeBy(300, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertTrue(channel.isOpen(),
                "完整帧后窗口已重置：旧窗口剩余 200ms < 已流逝 300ms 也不得误杀");

        channel.advanceTimeBy(700, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertFalse(channel.isOpen(), "新窗口（1000ms）到点必须关闭");
        channel.finishAndReleaseAll();
    }

    /**
     * MiMO 帧间空洞修复核心断言：REQUEST_COMPLETE 后守卫绝不取消（旧实现取消后
     * 帧间每 25 秒 1 字节可无限保活，红队 PoC 实测 90.4s 存活），而是切换为
     * 帧间窗口——静默 5s 到点强制断开。
     */
    @Test
    void requestCompleteSwitchesToFrameGapWindow() {
        EmbeddedChannel channel = new EmbeddedChannel(handler(1_000, 5_000));
        channel.pipeline().fireUserEventTriggered(AbsoluteTimeoutHandler.REQUEST_COMPLETE_EVENT);

        channel.advanceTimeBy(4_900, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertTrue(channel.isOpen(), "帧间窗口（5s）未到点不得关闭");

        channel.advanceTimeBy(100, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertFalse(channel.isOpen(), "响应后静默超过帧间间隔必须被强制断开");
        channel.finishAndReleaseAll();
    }

    @Test
    void frameWithinGapWindowKeepsConnectionAliveAndRestoresRequestWindow() {
        EmbeddedChannel channel = new EmbeddedChannel(handler(1_000, 5_000));
        channel.pipeline().fireUserEventTriggered(AbsoluteTimeoutHandler.REQUEST_COMPLETE_EVENT);

        channel.advanceTimeBy(2_000, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertTrue(channel.isOpen(), "帧间窗口（5s）内的静默必须放行");

        channel.writeInbound(new Object()); // 帧间窗口内来了完整帧：恢复 REQUEST 窗口
        channel.advanceTimeBy(900, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertTrue(channel.isOpen(), "帧间窗口内的复用必须放行并恢复绝对窗口");

        channel.advanceTimeBy(150, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertFalse(channel.isOpen(), "恢复后的绝对窗口（1000ms）到点必须关闭");
        channel.finishAndReleaseAll();
    }

    @Test
    void channelCloseCancelsKillTaskCleanly() {
        EmbeddedChannel channel = new EmbeddedChannel(handler(1_000, 5_000));
        channel.close();
        // 关闭是唯一真正取消定时任务的路径：任务取消后虚拟时间推进不得有任何副作用
        channel.advanceTimeBy(5_000, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertFalse(channel.isOpen());
        channel.finishAndReleaseAll();
    }
}
/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 */

package com.example.dns.proxy.dga;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.config.AiDgaMode;
import com.example.dns.core.codec.DnsQueryBuilder;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * AI 引擎双运行模式单测（真实默认模型 golden 概率）：
 * OBSERVE 命中高危必放行、BLOCK 命中高危必 NXDOMAIN、良性域名两模式均放行、
 * 推理异常降级放行、null 模式净化 OBSERVE。
 */
class AiDgaModeHandlerTest {

    /** 训练 golden：恶意概率 ~0.99996（> 默认阈值 0.90）。 */
    private static final String HIGH_RISK = "qwertyuiopasdfghjklzxcvbnm.com";
    /** 训练 golden：恶意概率 ~0.00001（良性）。 */
    private static final String BENIGN = "www.baidu.com";

    private static CnnInferenceEngine engine;

    @BeforeAll
    static void loadModel() throws IOException {
        Assumptions.assumeTrue(TestModels.isAvailable(),
                "jar 不再内置真权重：需 -Dyian.test.modelDir 或 DeepLearning/Out-Data");
        engine = new CnnInferenceEngine(TestModels.loadReal());
    }

    private static DnsRequest request(String domain) {
        return new DnsRequest("req-ai-1", "127.0.0.1", domain, RecordType.A, true,
                System.currentTimeMillis(), DnsQueryBuilder.build(domain, RecordType.A));
    }

    private AiDgaFilterHandler handler(AiDgaMode mode) {
        AiDgaFilterHandler handler = new AiDgaFilterHandler(engine, null, true, 0.90);
        handler.updateMode(mode);
        return handler;
    }

    /** 输出要求用例①：OBSERVE 命中高危 → 返回 null（正常放行，观察日志照常）。 */
    @Test
    void observeModeNeverBlocksHighRisk() {
        AiDgaFilterHandler h = handler(AiDgaMode.OBSERVE);
        DnsResponse blocked = h.inspect(request(HIGH_RISK));
        assertNull(blocked, "观察模式绝不拦截任何 DNS 请求");
    }

    /** 输出要求用例②：BLOCK 命中高危 → NXDOMAIN。 */
    @Test
    void blockModeReturnsNxdomainOnHighRisk() {
        AiDgaFilterHandler h = handler(AiDgaMode.BLOCK);
        DnsResponse blocked = h.inspect(request(HIGH_RISK));
        assertNotNull(blocked, "拦截模式高危必须返回拦截响应");
        assertEquals(DnsErrorCode.NXDOMAIN, blocked.rcode());
    }

    @Test
    void benignPassesInBothModes() {
        assertNull(handler(AiDgaMode.OBSERVE).inspect(request(BENIGN)));
        assertNull(handler(AiDgaMode.BLOCK).inspect(request(BENIGN)),
                "良性域名不得被误拦");
    }

    @Test
    void engineFailureDegradesToPassEvenInBlockMode() {
        java.util.concurrent.atomic.AtomicReference<CnnInferenceEngine> ref =
                new java.util.concurrent.atomic.AtomicReference<>(engine);
        AiDgaFilterHandler h = new AiDgaFilterHandler(ref, null, true, 0.90);
        h.updateMode(AiDgaMode.BLOCK);
        ref.set(null); // 模拟热替换窗口引擎瞬空：推理不可用必须放行（宁可漏拦不误断网）
        assertNull(h.inspect(request(HIGH_RISK)));
    }

    @Test
    void nullModeSanitizesToObserve() {
        AiDgaFilterHandler h = handler(AiDgaMode.BLOCK);
        h.updateMode(null);
        assertSame(AiDgaMode.OBSERVE, h.mode());
        assertNull(h.inspect(request(HIGH_RISK)));
    }

    @Test
    void disabledHandlerNeverInterferes() {
        AiDgaFilterHandler h = new AiDgaFilterHandler(engine, null, false, 0.90);
        h.updateMode(AiDgaMode.BLOCK);
        assertNull(h.inspect(request(HIGH_RISK)), "aiDgaEnabled=false 时模式不生效");
    }

    /**
     * 回归锁（v1.1.5-Beta2 纯云端下发）：初始空引擎的共享引用允许构造挂载
     * （旧实现抛「engine is required」导致加载失败即整链不挂、updater 永启不来）；
     * 引擎缺席时 BLOCK 模式也必须安全放行；云端热装载同一引用后即刻生效、免重启。
     */
    @Test
    void emptyEngineRefPassesThroughAndHotLoadTakesEffectWithoutRestart() {
        java.util.concurrent.atomic.AtomicReference<CnnInferenceEngine> ref =
                new java.util.concurrent.atomic.AtomicReference<>(null);
        AiDgaFilterHandler h = new AiDgaFilterHandler(ref, null, true, 0.90);
        h.updateMode(AiDgaMode.BLOCK);
        assertNull(h.inspect(request(HIGH_RISK)),
                "引擎未装载时即使 BLOCK 模式也必须安全放行（等待云端热装载）");
        ref.set(engine);
        DnsResponse blocked = h.inspect(request(HIGH_RISK));
        assertNotNull(blocked, "云端命中热装载后，同一 handler 引用必须即刻生效");
        assertEquals(DnsErrorCode.NXDOMAIN, blocked.rcode());
    }
}
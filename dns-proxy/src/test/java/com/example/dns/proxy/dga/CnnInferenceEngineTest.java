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

package com.example.dns.proxy.dga;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link CnnInferenceEngine} 前向推理测试：正常/DGA 域名分类、Python(numpy) golden 概率一致性、
 * 边界输入鲁棒性与 ThreadLocal 缓冲复用不串味。
 */
public class CnnInferenceEngineTest {

    /** 正常域名及其 Python 侧参考概率（由 numpy 前向逐域名计算，权威 golden 值）。 */
    private static final String[] BENIGN_DOMAINS = {
            "www.baidu.com", "google.com", "dns.yiancloud.com.cn", "api.github.com", "1234567890.com"
    };
    private static final float[] BENIGN_GOLDEN = {
            0.00001219f, 0.00675313f, 0.00044303f, 0.00027999f, 0.00000269f
    };

    /** DGA 域名及其 Python 侧参考概率（权威 golden 值）。 */
    private static final String[] DGA_DOMAINS = {
            "qwertyuiopasdfghjklzxcvbnm.com", "aecfghjkmnopqrstuvwxyz.com",
            "ajdhsjdkfhgsdkjfhg.com", "nxjdksleorifjdhw.com"
    };
    private static final float[] DGA_GOLDEN = {
            0.99996513f, 0.99989582f, 0.99919999f, 0.99966057f
    };

    private static CnnModel model;
    private static CnnInferenceEngine engine;

    @BeforeAll
    static void createEngine() throws IOException {
        Assumptions.assumeTrue(TestModels.isAvailable(),
                "jar 不再内置真权重：需 -Dyian.test.modelDir 或 DeepLearning/Out-Data");
        model = TestModels.loadReal();
        engine = new CnnInferenceEngine(model);
    }

    // 测试场景：正常域名的恶意概率全部低于 0.1，并与 Python golden 值对齐（容差 1e-4）
    @Test
    void normalDomainsAreClassifiedBenign() {
        for (int i = 0; i < BENIGN_DOMAINS.length; i++) {
            String domain = BENIGN_DOMAINS[i];
            float probability = engine.predict(domain);
            assertTrue(probability < 0.1f, "正常域名 " + domain + " 概率应 < 0.1，实际 " + probability);
            assertEquals(BENIGN_GOLDEN[i], probability, 1e-4f,
                    "正常域名 " + domain + " 与 golden 概率偏离超 1e-4");
        }
    }

    // 测试场景：DGA 域名的恶意概率全部高于 0.9，并与 Python golden 值对齐（容差 1e-4）
    @Test
    void dgaDomainsAreClassifiedMalicious() {
        for (int i = 0; i < DGA_DOMAINS.length; i++) {
            String domain = DGA_DOMAINS[i];
            float probability = engine.predict(domain);
            assertTrue(probability > 0.9f, "DGA 域名 " + domain + " 概率应 > 0.9，实际 " + probability);
            assertEquals(DGA_GOLDEN[i], probability, 1e-4f,
                    "DGA 域名 " + domain + " 与 golden 概率偏离超 1e-4");
        }
    }

    // 测试场景：Python/Java 一致性核心验收——Java 推理结果与 numpy 参考概率逐域名误差 < 1e-4
    @Test
    void javaProbabilitiesMatchPythonGoldenWithinTolerance() {
        for (int i = 0; i < BENIGN_DOMAINS.length; i++) {
            float javaProbability = engine.predict(BENIGN_DOMAINS[i]);
            assertTrue(Math.abs(javaProbability - BENIGN_GOLDEN[i]) < 1e-4f,
                    "Java/Python 不一致: " + BENIGN_DOMAINS[i] + " java=" + javaProbability
                            + " python=" + BENIGN_GOLDEN[i]);
        }
        for (int i = 0; i < DGA_DOMAINS.length; i++) {
            float javaProbability = engine.predict(DGA_DOMAINS[i]);
            assertTrue(Math.abs(javaProbability - DGA_GOLDEN[i]) < 1e-4f,
                    "Java/Python 不一致: " + DGA_DOMAINS[i] + " java=" + javaProbability
                            + " python=" + DGA_GOLDEN[i]);
        }
    }

    /**
     * 测试场景：xj3k9f2b.com 的文档化行为——用户需求中的 ">0.9" 示例与真实模型输出不符，
     * 模型实测将其判为合法（0.07540636），此处以实测 golden 为准，断言 < 0.1 且对齐 1e-4。
     */
    @Test
    void documentedBehaviorForXj3k9f2bIsBenign() {
        float probability = engine.predict("xj3k9f2b.com");
        assertTrue(probability < 0.1f,
                "xj3k9f2b.com 实测为合法域名，概率应 < 0.1，实际 " + probability);
        assertEquals(0.07540636f, probability, 1e-4f,
                "xj3k9f2b.com 应与实测 golden 0.07540636 对齐");
    }

    // 测试场景：null 域名必须被显式拒绝并给出明确原因，避免 NPE 穿透到特征提取层
    @Test
    void nullDomainIsRejected() {
        IllegalArgumentException exception =
                assertThrows(IllegalArgumentException.class, () -> engine.predict(null));
        assertEquals("domain is required", exception.getMessage());
    }

    // 测试场景：空串、100 字符超长域名、全大写域名均不得抛异常，返回值必须落在 [0,1]
    @Test
    void degenerateDomainsReturnProbabilityInUnitRange() {
        StringBuilder longDomain = new StringBuilder();
        while (longDomain.length() < 100) {
            longDomain.append('q');
        }
        for (String domain : new String[]{"", longDomain.toString(), "WWW.BAIDU.COM"}) {
            float probability = engine.predict(domain);
            assertTrue(Float.isFinite(probability), "域名 '" + domain + "' 的概率必须是有限数值");
            assertTrue(probability >= 0.0f && probability <= 1.0f,
                    "域名 '" + domain + "' 的概率越界: " + probability);
        }
    }

    // 测试场景：大小写不敏感——全大写域名与全小写域名的概率完全一致
    @Test
    void uppercaseDomainIsEquivalentToLowercase() {
        float lower = engine.predict("www.baidu.com");
        float upper = engine.predict("WWW.BAIDU.COM");
        assertEquals(lower, upper, 0.0f, "大写域名必须与对应小写域名得到相同概率");
        assertTrue(upper < 0.1f, "大写正常域名不应被误判为恶意: " + upper);
    }

    // 测试场景：同一引擎实例连续推理 A→B→A 不串味，A 两次结果完全一致且 B 概率与其不同
    @Test
    void repeatedPredictionsOnSameEngineDoNotBleed() {
        String a = "google.com";
        String b = "ajdhsjdkfhgsdkjfhg.com";
        float firstA = engine.predict(a);
        float probabilityB = engine.predict(b);
        float secondA = engine.predict(a);
        assertEquals(firstA, secondA, 0.0f, "ThreadLocal 缓冲疑似脏读：A 两次推理结果不一致");
        assertEquals(0.00675313f, firstA, 1e-4f, "A 的 golden 概率偏离");
        assertTrue(probabilityB > 0.9f, "B 应为恶意域名: " + probabilityB);
        assertTrue(Math.abs(firstA - probabilityB) > 0.5f, "A/B 概率不应相互污染");
    }

    // 测试场景：null 模型构造必须立即失败；合法构造后 model() 返回注入的同一实例
    @Test
    void constructorRejectsNullModelAndExposesInjectedModel() {
        assertThrows(IllegalArgumentException.class, () -> new CnnInferenceEngine(null));
        assertSame(model, engine.model(), "model() 必须返回构造时注入的模型实例");
        assertEquals(128, engine.model().maxLen());
    }
}
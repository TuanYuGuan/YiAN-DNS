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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 测试用真权重定位（v1.1.5-Beta2 纯云端下发轮）：主 jar 不再内置
 * {@code dga_cnn_model.json / model_meta.txt}（自研 IP 保护 + 下发闭环接管），
 * 需要真模型的回归用例从库外训练产物目录读取。
 *
 * <p>定位顺序：{@code -Dyian.test.modelDir=<目录>} 显式覆盖 → 相对 Maven 工作目录
 * （dns-proxy 模块）的 {@code ../../DeepLearning/Test-Fixtures}（golden 锚定权重，
 * 2026-12-02 训练导出，sha256 fc784a79…）。候选目录还须能通过
 * {@link CnnModelLoader} 试装载——旧长度（64）fixture 在当前
 * {@link CnnModel#MAX_LEN}=128 下装载即抛 IllegalArgumentException，同样视为不可用。
 * 均不可用时 {@link #isAvailable()} 为 false，用例以 Assumption 优雅跳过
 * （不误报挂、也不伪绿）；待 128 重训产物替换 fixture 后自动恢复。</p>
 */
public final class TestModels {

    /** 真权重目录覆盖属性名。 */
    public static final String MODEL_DIR_PROPERTY = "yian.test.modelDir";

    private TestModels() {
    }

    /** 解析真权重目录；找不到或与当前 MAX_LEN 不兼容返回 null。 */
    public static Path dir() {
        String override = System.getProperty(MODEL_DIR_PROPERTY);
        if (override != null && !override.isBlank()) {
            Path candidate = Path.of(override);
            if (Files.isRegularFile(candidate.resolve("dga_cnn_model.json"))
                    && loadable(candidate)) {
                return candidate;
            }
        }
        Path fallback = Path.of("..", "..", "DeepLearning", "Test-Fixtures").normalize();
        return Files.isRegularFile(fallback.resolve("dga_cnn_model.json"))
                && loadable(fallback) ? fallback : null;
    }

    /**
     * 试装载校验：长度/维度与当前 {@link CnnModel} 常量不匹配（如旧 64 fixture）
     * 视为不可用，让依赖真权重的用例整体 Assumption 跳过而非 ERROR。
     */
    private static boolean loadable(Path dir) {
        try {
            CnnModelLoader.load(dir.resolve("dga_cnn_model.json"), metaOrNull(dir));
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /** 真权重（dga_cnn_model.json）是否可用。 */
    public static boolean isAvailable() {
        return dir() != null;
    }

    /** model_meta.txt 可选存在。 */
    private static Path metaOrNull(Path dir) {
        Path meta = dir.resolve("model_meta.txt");
        return Files.isRegularFile(meta) ? meta : null;
    }

    /** 装载真模型（调用前必须先断言 {@link #isAvailable()}）。 */
    public static CnnModel loadReal() throws IOException {
        Path dir = dir();
        if (dir == null) {
            throw new IOException("真权重目录不可用（" + MODEL_DIR_PROPERTY
                    + " 或 DeepLearning/Test-Fixtures）");
        }
        return CnnModelLoader.load(dir.resolve("dga_cnn_model.json"), metaOrNull(dir));
    }

    /** 真模型 JSON 原始字节（HTTP 桩载荷；调用前必须先断言可用）。 */
    public static byte[] readModelBytes() throws IOException {
        Path dir = dir();
        if (dir == null) {
            throw new IOException("真权重目录不可用（" + MODEL_DIR_PROPERTY
                    + " 或 DeepLearning/Test-Fixtures）");
        }
        return Files.readAllBytes(dir.resolve("dga_cnn_model.json"));
    }

    /** 真 meta 字节；文件缺失时给最小合法 meta（桩仅需非空可下载体）。 */
    public static byte[] readMetaBytes() throws IOException {
        Path dir = dir();
        if (dir == null) {
            throw new IOException("真权重目录不可用");
        }
        Path meta = metaOrNull(dir);
        if (meta == null) {
            return "char_to_id 0 = PAD\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
        return Files.readAllBytes(meta);
    }
}
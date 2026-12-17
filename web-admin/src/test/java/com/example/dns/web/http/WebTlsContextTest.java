/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.http;

import com.example.dns.web.TestCertificates;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 管理面 PEM→SSLContext 工具测试：
 * <ol>
 *   <li>合法 X.509 证书链 + PKCS#8 私钥 → SSLContext 构建成功；</li>
 *   <li>文件缺失/证书格式错误 → 明确且脱敏的错误；</li>
 *   <li>PKCS#1 私钥 → 提示转换为 PKCS#8（不回显私钥内容）。</li>
 * </ol>
 */
class WebTlsContextTest {

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("合法证书链 + PKCS#8 私钥构建 SSLContext")
    void validPemBuildsContext() throws Exception {
        TestCertificates.PemFiles files = TestCertificates.generate(tempDir);
        assertNotNull(WebTlsContext.create(files.certFile(), files.keyFile()));
    }

    @Test
    @DisplayName("文件缺失：错误信息含路径且不含私钥内容")
    void missingFileFailsCleanly() {
        Path missingCert = tempDir.resolve("missing-cert.pem");
        Path missingKey = tempDir.resolve("missing-key.pem");
        WebTlsContext.TlsConfigException error = assertThrows(
                WebTlsContext.TlsConfigException.class,
                () -> WebTlsContext.create(missingCert, missingKey));
        assertTrue(error.getMessage().contains("不存在或不可读"));
        assertFalse(error.getMessage().contains("BEGIN PRIVATE KEY"));
    }

    @Test
    @DisplayName("PKCS#1 私钥被明确拒绝并提示转换为 PKCS#8")
    void pkcs1KeyRejectedWithGuidance() throws Exception {
        TestCertificates.PemFiles files = TestCertificates.generate(tempDir);
        Path pkcs1 = tempDir.resolve("legacy-key.pem");
        Files.writeString(pkcs1, "-----BEGIN RSA PRIVATE KEY-----\n"
                + "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n"
                + "-----END RSA PRIVATE KEY-----\n", StandardCharsets.US_ASCII);
        WebTlsContext.TlsConfigException error = assertThrows(
                WebTlsContext.TlsConfigException.class,
                () -> WebTlsContext.create(files.certFile(), pkcs1));
        assertTrue(error.getMessage().contains("PKCS#8"));
        assertFalse(error.getMessage().contains("MIIBOgIBAAJBAKj"));
    }

    @Test
    @DisplayName("非 PEM 证书被拒绝（错误信息脱敏）")
    void invalidCertificateRejected() throws Exception {
        TestCertificates.PemFiles files = TestCertificates.generate(tempDir);
        Path badCert = tempDir.resolve("bad-cert.pem");
        Files.writeString(badCert, "not a certificate\n", StandardCharsets.US_ASCII);
        WebTlsContext.TlsConfigException error = assertThrows(
                WebTlsContext.TlsConfigException.class,
                () -> WebTlsContext.create(badCert, files.keyFile()));
        assertTrue(error.getMessage().contains("证书"));
        assertFalse(error.getMessage().contains("not a certificate"));
    }
}
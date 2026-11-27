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

package com.example.dns.web.rulesource;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.io.InterruptedIOException;

/**
 * 官方源安全下载器（纯 JDK HttpClient）——拉取语义与内置列表
 * {@code filter-engine} 的 {@code RuleDownloader} 同款：
 * <ul>
 *   <li><b>重定向跟随</b>：{@code Redirect.NORMAL}——API-Server 对远程直链源
 *       以 302 下发实际地址，禁跟随会导致官方源永远无法加载（2026-11-26 联调实锤）；</li>
 *   <li><b>User-Agent</b>：{@value #USER_AGENT}，与内置列表一致，避免被源站按
 *       默认 Java UA 反爬拦截；</li>
 *   <li><b>重试</b>：{@value #DEFAULT_MAX_ATTEMPTS} 次指数退避（200ms 起步、上限 2s），
 *       仅对暂时性失败重试（网络异常/超时/HTTP 408/429/5xx/空响应）；
 *       4xx 与超体积不重试直接失败；</li>
 *   <li><b>SSRF 防护（雷区 7/8）</b>：首跳 {@link SsrfProtector#validate} 显式校验
 *       （错误信息精准）；跟随重定向后的<b>每一跳</b>都经
 *       {@link SsrfProtector#pinningProxySelector()} 在连接前重新校验并钉死 IPv4，
 *       重定向目标若为内网/保留段/仅 IPv6 会在连接前被拒——原“禁跟随防 SSRF 绕过”
 *       的安全语义由逐跳复验等价承接；</li>
 *   <li>响应体流式落盘 + 字节级体积上限；</li>
 *   <li>可选携带 API Key（下载官方受控入口时置于 Authorization 头）。</li>
 * </ul>
 *
 * <p><b>线程安全</b>：{@link HttpClient} 并发安全；本类无可变状态。</p>
 */
public final class SafeRuleDownloader {

    /** 默认响应体上限 10MB。 */
    public static final int DEFAULT_MAX_BYTES = 10 * 1024 * 1024;

    /** 默认尝试次数（与内置 RuleDownloader 同款）。 */
    public static final int DEFAULT_MAX_ATTEMPTS = 3;

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);
    private static final String USER_AGENT = "YiANDNS-RuleDownloader/1.0";

    private final HttpClient client;
    private final SsrfProtector protector;
    private final int maxBytes;
    private final int maxAttempts;

    public SafeRuleDownloader(SsrfProtector protector) {
        this(protector, DEFAULT_MAX_BYTES);
    }

    public SafeRuleDownloader(SsrfProtector protector, int maxBytes) {
        this(protector, maxBytes, DEFAULT_MAX_ATTEMPTS);
    }

    /** 包内可见全参构造：测试可注入更小上限与尝试次数。 */
    SafeRuleDownloader(SsrfProtector protector, int maxBytes, int maxAttempts) {
        if (maxBytes <= 0) {
            throw new IllegalArgumentException("maxBytes 必须为正: " + maxBytes);
        }
        if (maxAttempts <= 0) {
            throw new IllegalArgumentException("maxAttempts 必须为正: " + maxAttempts);
        }
        this.protector = protector == null ? new SsrfProtector() : protector;
        this.maxBytes = maxBytes;
        this.maxAttempts = maxAttempts;
        this.client = HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .proxy(this.protector.pinningProxySelector())
                .build();
    }

    public int maxBytes() {
        return maxBytes;
    }

    public int maxAttempts() {
        return maxAttempts;
    }

    /**
     * 下载指定 URL 到目标文件（不带 API Key）。
     *
     * @param url        规则源地址（http/https）
     * @param targetFile 落盘目标（临时文件）
     */
    public void fetch(String url, Path targetFile) throws IOException, InterruptedException {
        fetch(url, null, targetFile);
    }

    /**
     * 下载指定 URL 到目标文件，可选携带 API Key；暂时性失败按指数退避重试。
     *
     * @param url        规则源地址（http/https）
     * @param apiKey     API Key（可为 {@code null}，下载官方受控入口时使用）
     * @param targetFile 落盘目标（临时文件）
     * @throws DownloadException 最终失败（含原因摘要），消息进入源状态 lastError
     */
    public void fetch(String url, String apiKey, Path targetFile)
            throws IOException, InterruptedException {
        URI uri = URI.create(url);
        // 雷区 7：首跳显式校验（协议/IPv4 Only/内网拦截），失败抛 SsrfException；
        // 后续跳（含重定向目标）由 pinningProxySelector 在连接前复验
        protector.validate(uri);
        String lastError = "";
        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            try {
                fetchOnce(uri, apiKey, targetFile);
                return;
            } catch (TransientFetchException transientFailure) {
                lastError = transientFailure.getMessage();
            }
            if (attempt + 1 < maxAttempts) {
                sleepBackoff(attempt);
            }
        }
        throw new DownloadException(
                "重试 " + maxAttempts + " 次后仍失败: " + lastError + " - " + url);
    }

    /** 单次拉取：成功写盘返回；暂时性失败抛 {@link TransientFetchException}。 */
    private void fetchOnce(URI uri, String apiKey, Path targetFile)
            throws IOException, InterruptedException {
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                .timeout(REQUEST_TIMEOUT)
                .header("User-Agent", USER_AGENT)
                .header("Accept", "text/plain, */*");
        if (apiKey != null && !apiKey.isBlank()) {
            builder.header("Authorization", "Bearer " + apiKey);
        }
        HttpResponse<InputStream> response;
        try {
            response = client.send(builder.GET().build(),
                    HttpResponse.BodyHandlers.ofInputStream());
        } catch (HttpTimeoutException timeout) {
            throw new TransientFetchException("请求超时");
        } catch (InterruptedIOException interruptedIo) {
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException(interruptedIo.getMessage());
            }
            throw new TransientFetchException(
                    "连接中断: " + interruptedIo.getClass().getSimpleName());
        } catch (SsrfException ssrf) {
            // pinningProxySelector.select() 对本跳 URI 校验失败（内网/IPv6/非法协议等）
            throw new DownloadException("SSRF 校验拒绝: " + ssrf.getMessage());
        }

        int status = response.statusCode();
        if (status == 408 || status == 429 || status >= 500) {
            closeQuietly(response.body());
            throw new TransientFetchException("HTTP " + status);
        }
        if (status != 200) {
            // NORMAL 模式下 3xx 已被跟随；到达此处的 4xx 不值得重试
            closeQuietly(response.body());
            throw new DownloadException("下载失败 HTTP " + status + " - " + uri);
        }

        long total;
        try (InputStream in = response.body();
             OutputStream out = Files.newOutputStream(targetFile,
                     StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING)) {
            long declared = response.headers().firstValueAsLong("content-length").orElse(-1L);
            if (declared > maxBytes) {
                throw new DownloadException("响应体声明长度超过上限 " + maxBytes + " 字节 - " + uri);
            }
            total = 0;
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) > 0) {
                total += n;
                if (total > maxBytes) {
                    throw new DownloadException("响应体超过上限 " + maxBytes + " 字节 - " + uri);
                }
                out.write(buffer, 0, n);
            }
        }
        if (total == 0) {
            // 对齐内置 RuleDownloader：空响应视为暂时性失败，退避后重试
            throw new TransientFetchException("响应内容为空");
        }
    }

    /** 可重试的暂时性失败（网络异常/超时/408/429/5xx/空响应）。 */
    private static final class TransientFetchException extends RuntimeException {
        TransientFetchException(String message) {
            super(message);
        }
    }

    /** 与内置 RuleDownloader 同款的指数退避：200ms 起步、逐次翻倍、上限 2s。 */
    private static void sleepBackoff(int attempt) {
        long millis = Math.min(2000L, 200L << Math.min(attempt, 3));
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
                // 关闭失败不影响错误上报
            }
        }
    }
}
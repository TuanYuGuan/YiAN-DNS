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

package com.example.dns.filter.remote;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;


/**
 * 远程规则下载器：HTTP/HTTPS 并发拉取、指数退避重试、响应体大小上限与格式自动识别。
 * 所有网络等待都在虚拟线程中完成，不占用 DNS 查询线程或 Web IO 线程。
 */
public final class RuleDownloader implements AutoCloseable {

    public static final int DEFAULT_MAX_ATTEMPTS = 3;
    public static final int DEFAULT_MAX_BYTES = 8 * 1024 * 1024;

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(20);
    private static final String USER_AGENT = "YiANDNS-RuleDownloader/1.0";

    public record DownloadResult(RemoteRuleSource source, boolean success, String content,
                                 RuleFormat format, int bytes, int attempts, String error) {
        public DownloadResult {
            content = content == null ? "" : content;
            format = format == null ? RuleFormat.EMPTY : format;
            error = error == null ? "" : error;
        }
    }

    private final HttpClient client;
    private final ExecutorService executor;
    private final int maxAttempts;
    private final int maxBytes;

    public RuleDownloader() {
        this(DEFAULT_MAX_ATTEMPTS, DEFAULT_MAX_BYTES);
    }

    public RuleDownloader(int maxAttempts, int maxBytes) {
        this.maxAttempts = Math.max(1, maxAttempts);
        this.maxBytes = Math.max(1024, maxBytes);
        this.client = HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        this.executor = Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("rule-download-", 0).factory());
    }

    public CompletableFuture<DownloadResult> fetch(RemoteRuleSource source) {
        return CompletableFuture.supplyAsync(() -> fetchBlocking(source), executor);
    }

    /** 并发下载所有源；单个失败不影响其他源，结果顺序与输入一致。 */
    public CompletableFuture<List<DownloadResult>> fetchAll(Collection<RemoteRuleSource> sources) {
        List<RemoteRuleSource> ordered = List.copyOf(sources);
        List<CompletableFuture<DownloadResult>> futures = new ArrayList<>(ordered.size());
        for (RemoteRuleSource source : ordered) {
            futures.add(fetch(source));
        }
        CompletableFuture<?>[] all = futures.toArray(CompletableFuture[]::new);
        return CompletableFuture.allOf(all).thenApply(ignored -> {
            List<DownloadResult> results = new ArrayList<>(futures.size());
            for (CompletableFuture<DownloadResult> future : futures) {
                results.add(future.join());
            }
            return List.copyOf(results);
        });
    }

    private DownloadResult fetchBlocking(RemoteRuleSource source) {
        String lastError = "";
        int attempts = 0;
        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            attempts = attempt + 1;
            try {
                HttpRequest request = HttpRequest.newBuilder(source.uri())
                        .timeout(REQUEST_TIMEOUT)
                        .header("User-Agent", USER_AGENT)
                        .header("Accept", "text/plain, text/*, */*")
                        .GET()
                        .build();
                HttpResponse<byte[]> response = client.send(request,
                        HttpResponse.BodyHandlers.ofByteArray());
                int status = response.statusCode();
                if (status >= 200 && status < 300) {
                    byte[] body = response.body();
                    if (body == null || body.length == 0) {
                        lastError = "响应内容为空";
                    } else if (body.length > maxBytes) {
                        return failure(source, attempts,
                                "响应体超过上限 " + maxBytes + " 字节");
                    } else {
                        long declared = response.headers()
                                .firstValueAsLong("content-length").orElse(-1L);
                        if (declared > maxBytes) {
                            return failure(source, attempts,
                                    "响应体声明长度超过上限 " + maxBytes + " 字节");
                        }
                        String content = new String(body, StandardCharsets.UTF_8);
                        if (content.startsWith("\uFEFF")) {
                            content = content.substring(1);
                        }
                        return new DownloadResult(source, true, content,
                                RuleFormatDetector.detect(content), body.length, attempts, "");
                    }
                } else if (status == 408 || status == 429 || status >= 500) {
                    lastError = "HTTP " + status;
                } else {
                    return failure(source, attempts, "HTTP " + status);
                }
            } catch (HttpTimeoutException e) {
                lastError = "请求超时";
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return failure(source, attempts, "下载被中断");
            } catch (Exception e) {
                lastError = e.getClass().getSimpleName()
                        + (e.getMessage() == null ? "" : ": " + e.getMessage());
            }
            if (attempt + 1 < maxAttempts) {
                sleepBackoff(attempt);
            }
        }
        return failure(source, attempts, lastError);
    }

    private static DownloadResult failure(RemoteRuleSource source, int attempts, String error) {
        return new DownloadResult(source, false, "", RuleFormat.EMPTY, 0, attempts, error);
    }

    private static void sleepBackoff(int attempt) {
        long millis = Math.min(2000L, 200L << Math.min(attempt, 3));
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public int maxAttempts() {
        return maxAttempts;
    }

    public int maxBytes() {
        return maxBytes;
    }

    @Override
    public void close() {
        executor.shutdownNow();
    }

}
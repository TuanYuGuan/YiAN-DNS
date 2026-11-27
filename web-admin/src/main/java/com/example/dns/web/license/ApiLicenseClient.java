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

package com.example.dns.web.license;

import com.example.dns.web.http.JsonSupport;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * 官方 API-Server 客户端（纯 JDK HttpClient）。
 *
 * <p>基础地址固定为生产环境 {@value #DEFAULT_BASE_URL}
 * （Apache 将 {@code /api} 反代到回环 {@code 6060}）；构造器保留 baseUrl 入参，
 * 仅供测试指向本地桩服务，生产代码一律使用无参构造。</p>
 *
 * <p>方法：授权查询（{@code /v1/license}）、目录拉取（{@code /v1/catalog}）、
 * 遥测上报（{@code /v1/telemetry}）。下载不走本类——由带 SSRF 校验收缩的
 * {@code SafeRuleDownloader} 执行。</p>
 *
 * <p><b>线程安全</b>：{@link HttpClient} 并发安全；本类无可变状态。</p>
 *
 * <p><b>安全假设</b>：API Key 仅置于请求头，不入日志；响应按状态码分流，
 * 401 表示凭据无效/过期（由调用方决定保留已加载规则）。</p>
 */
public final class ApiLicenseClient {

    /** 生产基础地址（写死；Apache 反代 {@code /api} → 127.0.0.1:6060）。 */
    public static final String DEFAULT_BASE_URL = "https://api.yiancloud.com.cn/api";

    /**
     * 显式 User-Agent：Cloudflare 对无 UA 请求会返回 1010（browser_signature_banned），
     * 显式声明可避免网关在反代/WAF 变更后被误判为空客户端；同时便于服务端日志识别。
     */
    private static final String USER_AGENT = "YiANDNS/1.1.0 (community-telemetry)";

    /**
     * 设备码请求头：社区版匿名上报以此替代 {@code Authorization: Bearer <API Key>}。
     * 服务端以 JSON Body 中的 {@code uuidCode} 为真源，本头用于代理层/网关侧识别。
     */
    public static final String CLIENT_UUID_HEADER = "X-Client-UUID";

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
    private static final int LOG_BODY_LIMIT = 200;

    private final String baseUrl;
    private final HttpClient http;

    public ApiLicenseClient() {
        this(DEFAULT_BASE_URL);
    }

    /**
     * 可注入基础地址的构造（测试用本地桩）。
     *
     * @param baseUrl 形如 {@code http://127.0.0.1:端口/api}（允许尾斜杠）
     */
    public ApiLicenseClient(String baseUrl) {
        String normalized = baseUrl == null ? "" : baseUrl.trim();
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        this.baseUrl = normalized;
        this.http = HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public String baseUrl() {
        return baseUrl;
    }

    /** 状态码 + 解析结果的轻量封装。 */
    public record ApiResult<T>(int status, T value) {
        public boolean ok() {
            return status >= 200 && status < 300;
        }
    }

    /** 查询授权信息（200 → {@link LicenseInfo}；401 → 无效；其余 → 异常状态）。 */
    public ApiResult<LicenseInfo> fetchLicense(String apiKey)
            throws IOException, InterruptedException {
        HttpRequest request = builder(baseUrl + "/v1/license", apiKey, null).GET().build();
        HttpResponse<String> response = http.send(request,
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        LicenseInfo info = response.statusCode() == 200 ? parseLicense(response.body()) : null;
        return new ApiResult<>(response.statusCode(), info);
    }

    /** 拉取分级目录（200 → 条目列表；401 → 授权无效）。 */
    public ApiResult<List<CatalogSource>> fetchCatalog(String apiKey)
            throws IOException, InterruptedException {
        HttpRequest request = builder(baseUrl + "/v1/catalog", apiKey, null).GET().build();
        HttpResponse<String> response = http.send(request,
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        List<CatalogSource> sources = response.statusCode() == 200
                ? parseCatalog(response.body()) : List.of();
        return new ApiResult<>(response.statusCode(), sources);
    }

    /** 上报最小集遥测（授权版，不含域名/IP）；返回 HTTP 状态码。 */
    public int reportTelemetry(String apiKey, String clientVersion, long uptimeSeconds,
                               long queryTotal, long blockedTotal, double peakQps)
            throws IOException, InterruptedException {
        return reportTelemetry(apiKey, clientVersion, uptimeSeconds, queryTotal,
                blockedTotal, peakQps, 0d, 0d, 0d, 0d);
    }

    /**
     * 上报授权版遥测（含延迟分位 P50/P95/P99/P999，毫秒）。
     *
     * <p>兼容入口：不携带设备码，仅有 API Key 的旧客户端仍可上报。</p>
     *
     * @return HTTP 状态码
     */
    public int reportTelemetry(String apiKey, String clientVersion, long uptimeSeconds,
                               long queryTotal, long blockedTotal, double peakQps,
                               double latencyP50Ms, double latencyP95Ms,
                               double latencyP99Ms, double latencyP999Ms)
            throws IOException, InterruptedException {
        return reportTelemetry(apiKey, null, clientVersion, uptimeSeconds, queryTotal,
                blockedTotal, peakQps, latencyP50Ms, latencyP95Ms, latencyP99Ms, latencyP999Ms);
    }

    /**
     * 上报授权版遥测（携带设备码，推荐入口）。
     *
     * <p>授权版同时携带 {@code Authorization: Bearer <API Key>} 与
     * {@code X-Client-UUID}；{@code uuidCode} 为空时退化为旧行为。</p>
     *
     * @param apiKey   明文 API Key
     * @param uuidCode 实例设备码（32 位十六进制；可为 {@code null}）
     * @return HTTP 状态码
     */
    public int reportTelemetry(String apiKey, String uuidCode, String clientVersion,
                               long uptimeSeconds, long queryTotal, long blockedTotal,
                               double peakQps, double latencyP50Ms, double latencyP95Ms,
                               double latencyP99Ms, double latencyP999Ms)
            throws IOException, InterruptedException {
        ObjectNode payload = telemetryPayload(clientVersion, uptimeSeconds, queryTotal,
                blockedTotal, peakQps, latencyP50Ms, latencyP95Ms, latencyP99Ms, latencyP999Ms,
                uuidCode);
        return postTelemetry(baseUrl + "/v1/telemetry", apiKey, payload, uuidCode);
    }

    /**
     * 上报社区版匿名遥测（无需 API Key）。
     *
     * <p>设备码合法（32 位十六进制）时：{@code POST /v1/telemetry}，
     * 请求头 {@code X-Client-UUID}，Body 含 {@code uuidCode}；
     * 设备码缺失/格式非法（旧版 {@code clientId}）时回退
     * {@code POST /v1/telemetry/anonymous}，仅携带 {@code clientId}。</p>
     *
     * @param uuidCode 实例设备码（生产装配由 {@link InstanceUuidManager} 提供）
     * @return HTTP 状态码
     */
    public int reportAnonymousTelemetry(String uuidCode, String clientVersion, long uptimeSeconds,
                                        long queryTotal, long blockedTotal, double peakQps,
                                        double latencyP50Ms, double latencyP95Ms,
                                        double latencyP99Ms, double latencyP999Ms)
            throws IOException, InterruptedException {
        String normalized = normalizeUuidCode(uuidCode);
        ObjectNode payload = telemetryPayload(clientVersion, uptimeSeconds, queryTotal,
                blockedTotal, peakQps, latencyP50Ms, latencyP95Ms, latencyP99Ms, latencyP999Ms,
                normalized);
        if (normalized.isEmpty()) {
            // 旧客户端兼容：没有合法设备码时仍走历史匿名端点，不发送 X-Client-UUID
            payload.put("clientId", uuidCode == null ? "" : uuidCode.trim());
            return postTelemetry(baseUrl + "/v1/telemetry/anonymous", null, payload, null);
        }
        // 双写 clientId 兼容尚未升级的旧服务端；新服务端以 uuidCode 为准
        payload.put("clientId", normalized);
        return postTelemetry(baseUrl + "/v1/telemetry", null, payload, normalized);
    }

    /**
     * 遥测上报统一发送入口：打印脱敏请求/响应日志，便于与 API-Server 日志对账。
     *
     * <p><b>日志口径</b>：只输出目标 URL、脱敏后的 Authorization（保留前后 4 位）、
     * 设备码、JSON Payload 与响应状态/前 200 字符；<b>绝不输出 Key 明文</b>。
     * 设备码本身是 SHA-256 哈希，不含 MAC/主机名/IP，可安全打印。</p>
     *
     * @param url      完整目标地址
     * @param apiKey   明文 API Key（匿名端点传 {@code null}）
     * @param payload  JSON 报文
     * @param uuidCode 设备码（可为 {@code null}）
     * @return HTTP 状态码
     */
    private int postTelemetry(String url, String apiKey, ObjectNode payload, String uuidCode)
            throws IOException, InterruptedException {
        String json = JsonSupport.MAPPER.writeValueAsString(payload);
        String masked = maskApiKey(apiKey);
        String normalizedUuid = normalizeUuidCode(uuidCode);
        System.err.println("[INFO] 遥测上报 POST " + url
                + " | Authorization: " + (masked.isEmpty() ? "<none>" : "Bearer " + masked)
                + " | X-Client-UUID: " + (normalizedUuid.isEmpty() ? "<none>" : normalizedUuid)
                + " | Payload: " + json);
        HttpRequest request = builder(url, apiKey, normalizedUuid)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response = http.send(request,
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        System.err.println("[INFO] 遥测上报响应 HTTP " + response.statusCode()
                + " | Body: " + abbreviate(response.body()));
        return response.statusCode();
    }

    /**
     * 归一化设备码：去空白转小写，仅接受 32 位十六进制；非法值返回空串。
     *
     * @param uuidCode 原始设备码
     * @return 合法设备码或空串
     */
    private static String normalizeUuidCode(String uuidCode) {
        if (uuidCode == null) {
            return "";
        }
        String normalized = uuidCode.trim().toLowerCase(java.util.Locale.ROOT);
        return InstanceFingerprint.isValidUuidCode(normalized) ? normalized : "";
    }

    /**
     * 对外展示用 Key 掩码：保留前 4 位与后 4 位；空值返回空串。
     *
     * @param apiKey 明文 Key
     * @return 掩码文本（不泄露中段）
     */
    private static String maskApiKey(String apiKey) {
        if (apiKey == null || apiKey.isBlank()) {
            return "";
        }
        String trimmed = apiKey.trim();
        if (trimmed.length() <= 8) {
            return "********";
        }
        return trimmed.substring(0, 4) + "********"
                + trimmed.substring(trimmed.length() - 4);
    }

    /**
     * 截断日志响应体，避免异常大响应污染日志。
     *
     * @param body 响应体（可为 {@code null}）
     * @return 至多 {@value #LOG_BODY_LIMIT} 字符
     */
    private static String abbreviate(String body) {
        if (body == null) {
            return "";
        }
        String compact = body.replace('\n', ' ').replace('\r', ' ');
        return compact.length() > LOG_BODY_LIMIT
                ? compact.substring(0, LOG_BODY_LIMIT) + "..."
                : compact;
    }

    private ObjectNode telemetryPayload(String clientVersion, long uptimeSeconds, long queryTotal,
                                        long blockedTotal, double peakQps,
                                        double latencyP50Ms, double latencyP95Ms,
                                        double latencyP99Ms, double latencyP999Ms,
                                        String uuidCode) {
        ObjectNode payload = JsonSupport.MAPPER.createObjectNode();
        payload.put("clientVersion", clientVersion == null ? "" : clientVersion);
        // 客户端运行 JDK 版本（与客户端同 JVM；上限 64 字符与库列宽一致）
        payload.put("javaVersion", jdkVersion());
        String normalizedUuid = normalizeUuidCode(uuidCode);
        if (!normalizedUuid.isEmpty()) {
            payload.put("uuidCode", normalizedUuid);
        }
        payload.put("uptimeSeconds", Math.max(0L, uptimeSeconds));
        payload.put("queryTotal", Math.max(0L, queryTotal));
        payload.put("blockedTotal", Math.max(0L, blockedTotal));
        payload.put("peakQps", Math.max(0d, peakQps));
        payload.put("latencyP50Ms", Math.max(0d, latencyP50Ms));
        payload.put("latencyP95Ms", Math.max(0d, latencyP95Ms));
        payload.put("latencyP99Ms", Math.max(0d, latencyP99Ms));
        payload.put("latencyP999Ms", Math.max(0d, latencyP999Ms));
        payload.put("reportedAt", System.currentTimeMillis());
        return payload;
    }

    /** 客户端运行 JDK 版本（与客户端同 JVM；上限 64 字符）。 */
    private static String jdkVersion() {
        String version = System.getProperty("java.version", "");
        if (version == null) {
            return "";
        }
        return version.length() > 64 ? version.substring(0, 64) : version;
    }

    private HttpRequest.Builder builder(String url, String apiKey, String uuidCode) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", "application/json")
                .header("User-Agent", USER_AGENT);
        if (apiKey != null && !apiKey.isBlank()) {
            builder.header("Authorization", "Bearer " + apiKey);
        }
        if (uuidCode != null && !uuidCode.isBlank()) {
            builder.header(CLIENT_UUID_HEADER, uuidCode);
        }
        return builder;
    }

    private static LicenseInfo parseLicense(String body) throws IOException {
        JsonNode root = JsonSupport.MAPPER.readTree(body);
        return new LicenseInfo(
                root.path("username").asText(""),
                root.path("tier").asText(""),
                root.hasNonNull("startAtMs") ? root.get("startAtMs").asLong() : null,
                root.hasNonNull("expiresAtMs") ? root.get("expiresAtMs").asLong() : null,
                root.path("status").asText(""));
    }

    private static List<CatalogSource> parseCatalog(String body) throws IOException {
        JsonNode root = JsonSupport.MAPPER.readTree(body);
        JsonNode array = root.path("sources");
        List<CatalogSource> out = new ArrayList<>();
        if (!array.isArray()) {
            return out;
        }
        for (JsonNode node : array) {
            out.add(new CatalogSource(
                    node.path("id").asText(""),
                    node.path("name").asText(""),
                    node.path("description").asText(""),
                    node.path("requiredTier").asText("FREE"),
                    node.path("listType").asText("BLACK"),
                    node.path("ruleCount").asInt(0),
                    node.path("version").asText(""),
                    node.path("updatedAt").asText(""),
                    node.path("downloadUrl").asText("")));
        }
        return out;
    }
}
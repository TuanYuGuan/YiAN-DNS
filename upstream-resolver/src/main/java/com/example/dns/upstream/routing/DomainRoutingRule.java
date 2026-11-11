package com.example.dns.upstream.routing;

import com.example.dns.upstream.UpstreamCandidate;
import com.example.dns.upstream.UpstreamEndpoint;
import com.example.dns.upstream.UpstreamProtocol;
import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.transport.TransportFactory;
import com.example.dns.upstream.transport.UpstreamTransport;

import java.util.Locale;
import java.util.Objects;

/**
 * 域名分流（Split DNS）单条规则：命中的域名直连指定的专属上游。
 *
 * <p>每条规则持有独立的传输通道与独立的 {@link UpstreamHealth} 熔断器，
 * 与默认上游池完全不共享状态；专属上游超时/失败不会污染默认池的熔断计数。</p>
 *
 * <p>upstreamAddress 语法：{@code [scheme://]host[:port]}，scheme ∈ udp/tcp/dot/doh
 * （缺省 udp），端口缺省按协议默认（udp/tcp=53、dot=853、doh=443）。</p>
 */
public record DomainRoutingRule(
        String domainPattern,
        UpstreamEndpoint endpoint,
        long timeoutMs,
        UpstreamCandidate candidate
) {

    /** 专属上游熔断阈值：连续失败 3 次熔断（与 UpstreamConfig 默认一致）。 */
    public static final int FAILURE_THRESHOLD = 3;
    /** 专属上游熔断冷却时长（毫秒）：10 秒后半开试探。 */
    public static final long COOLDOWN_MS = 10_000;
    /** 独立超时默认值（毫秒）：命中分流且规则未配置 timeoutMs 时生效。 */
    public static final long DEFAULT_TIMEOUT_MS = 2_000;

    public DomainRoutingRule {
        Objects.requireNonNull(domainPattern, "domainPattern");
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(candidate, "candidate");
    }

    /**
     * 从配置语义构建规则：解析 upstreamAddress 并创建专属传输通道与熔断器。
     * 地址无法解析（未知协议前缀/端口越界/域名不可解析）时抛 IllegalArgumentException，
     * 由装配方告警跳过该条目。
     */
    public static DomainRoutingRule of(String domainPattern, String upstreamAddress, long timeoutMs) {
        String pattern = normalizePattern(domainPattern);
        UpstreamEndpoint parsed = parseEndpoint(upstreamAddress);
        long effectiveTimeout = timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
        UpstreamEndpoint endpoint = parsed.withTimeout(effectiveTimeout);
        UpstreamTransport transport = TransportFactory.create(endpoint);
        UpstreamHealth health = new UpstreamHealth(FAILURE_THRESHOLD, COOLDOWN_MS);
        return new DomainRoutingRule(pattern, endpoint, effectiveTimeout,
                new UpstreamCandidate(endpoint, transport, health));
    }

    /** 规范化域名规则：小写、去首尾空白与尾点。 */
    public static String normalizePattern(String raw) {
        String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        while (value.endsWith(".")) {
            value = value.substring(0, value.length() - 1);
        }
        return value;
    }

    /**
     * 解析 {@code [scheme://]host[:port]} 为上游端点。
     * IPv6 主机支持 {@code [::1]:53} 括号形式。
     */
    static UpstreamEndpoint parseEndpoint(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("上游地址不能为空");
        }
        String value = raw.trim();
        UpstreamProtocol protocol = UpstreamProtocol.UDP;
        int port = 53;
        int schemeEnd = value.indexOf("://");
        if (schemeEnd > 0) {
            String scheme = value.substring(0, schemeEnd).toLowerCase(Locale.ROOT);
            protocol = switch (scheme) {
                case "udp" -> UpstreamProtocol.UDP;
                case "tcp" -> UpstreamProtocol.TCP;
                case "dot" -> UpstreamProtocol.DOT;
                case "doh" -> UpstreamProtocol.DOH;
                default -> throw new IllegalArgumentException(
                        "不支持的协议前缀: " + scheme + "（允许 udp/tcp/dot/doh）");
            };
            port = switch (protocol) {
                case UDP, TCP -> 53;
                case DOT -> 853;
                case DOH -> 443;
            };
            value = value.substring(schemeEnd + 3);
        }
        if (value.isEmpty()) {
            throw new IllegalArgumentException("上游地址缺少主机部分: " + raw);
        }
        String host = value;
        int bracketEnd = value.indexOf(']');
        if (value.charAt(0) == '[' && bracketEnd > 0) {
            host = value.substring(1, bracketEnd);
            String rest = value.substring(bracketEnd + 1);
            if (rest.startsWith(":")) {
                port = parsePort(rest.substring(1), raw);
            }
        } else {
            int lastColon = value.lastIndexOf(':');
            if (lastColon > 0 && value.indexOf(':') == lastColon) {
                String suffix = value.substring(lastColon + 1);
                if (!suffix.isEmpty() && isAllDigits(suffix)) {
                    port = parsePort(suffix, raw);
                    host = value.substring(0, lastColon);
                }
            }
        }
        if (host.isEmpty()) {
            throw new IllegalArgumentException("上游地址缺少主机部分: " + raw);
        }
        return new UpstreamEndpoint(host, port, protocol, 0, 0, null, null);
    }

    private static int parsePort(String value, String raw) {
        try {
            int port = Integer.parseInt(value);
            if (port < 1 || port > 65535) {
                throw new NumberFormatException();
            }
            return port;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("非法端口: " + value + "（地址: " + raw + "）");
        }
    }

    private static boolean isAllDigits(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
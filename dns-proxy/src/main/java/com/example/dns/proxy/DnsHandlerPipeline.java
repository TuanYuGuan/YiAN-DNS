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

package com.example.dns.proxy;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.api.ResolvedRecord;
import com.example.dns.cache.DnsCache;
import com.example.dns.core.codec.DnsQueryBuilder;
import com.example.dns.core.exchange.DnsExchange;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.filter.FilterAction;
import com.example.dns.filter.FilterActionType;

import com.example.dns.filter.FilterEngine;
import com.example.dns.filter.FilterResult;
import com.example.dns.logging.QueryLogEntry;
import com.example.dns.logging.QueryLogWriter;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.plugin.DnsRequestFilter;
import com.example.dns.plugin.DnsResponseFilter;
import com.example.dns.plugin.RequestFilterDecision;
import com.example.dns.plugin.ResponseFilterDecision;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.function.Function;

/**
 * 查询处理链：DnsExchange 贯穿全程。
 * 请求阶段按装载顺序执行多个 DnsRequestFilter，响应阶段按装载顺序执行多个 DnsResponseFilter。
 * 核心步骤：请求链 → 内置黑白名单 → 缓存 → 上游解析 → 响应链 → 日志/指标。
 */
public final class DnsHandlerPipeline {

    static final String ATTR_MATCHED_RULE = "querylog.matchedRule";
    static final String ATTR_BLOCKED = "querylog.blocked";
    /** 过滤引擎命中（拦截或重写）：两者均不回源，缓存命中率统计须排除。 */
    static final String ATTR_FILTER_BLOCKED = "querylog.filterBlocked";
    /** 标记本轮已跟随过 CNAME 重写目标，防止目标再次命中重写规则造成递归。 */
    static final String ATTR_CNAME_FOLLOWED = "querylog.cnameFollowed";

    private final FilterEngine filterEngine;
    private volatile DnsCache cache;
    private volatile Function<DnsRequest, CompletionStage<DnsResponse>> resolver;
    private final List<DnsRequestFilter> requestFilters;
    private final List<DnsResponseFilter> responseFilters;
    private final QueryLogWriter queryLogWriter;
    private final MetricsRegistry metrics;

    public DnsHandlerPipeline(
            FilterEngine filterEngine,
            DnsCache cache,
            Function<DnsRequest, CompletionStage<DnsResponse>> resolver,
            List<DnsRequestFilter> requestFilters,
            List<DnsResponseFilter> responseFilters,
            QueryLogWriter queryLogWriter,
            MetricsRegistry metrics) {
        this.filterEngine = filterEngine;
        this.cache = cache;
        this.resolver = resolver;
        this.requestFilters = requestFilters == null ? List.of() : List.copyOf(requestFilters);
        this.responseFilters = responseFilters == null ? List.of() : List.copyOf(responseFilters);
        this.queryLogWriter = queryLogWriter;
        this.metrics = metrics;
    }

    /** 运行期热替换缓存实例（配置变更时由网关调用）；传 null 表示关闭缓存。 */
    public void updateCache(DnsCache newCache) {
        this.cache = newCache;
    }

    /** 运行期热替换上游解析器（重建 UpstreamForwarder 后由网关调用）。 */
    public void updateResolver(Function<DnsRequest, CompletionStage<DnsResponse>> newResolver) {
        this.resolver = newResolver;
    }

    public CompletionStage<DnsResponse> handle(DnsExchange exchange) {
        long start = System.currentTimeMillis();
        DnsRequest request = exchange.request();
        metrics.incrementCounter("dns.query.total");

        RequestOutcome outcome = applyRequestFilters(request);
        if (outcome.dropped()) {
            metrics.incrementCounter("dns.query.dropped");
            exchange.drop();
            return CompletableFuture.completedFuture(null);
        }
        DnsRequest current = outcome.request();
        if (outcome.shortCircuit() != null) {
            metrics.incrementCounter("dns.query.filter.respond");
            return CompletableFuture.completedFuture(
                    finish(exchange, current, outcome.shortCircuit(), start));
        }

        if (filterEngine != null) {
            FilterResult filterResult = filterEngine.evaluate(current);
            if (filterResult instanceof FilterResult.Blocked blocked) {
                if (blocked.matchedRule() != null) {
                    exchange.attribute(ATTR_MATCHED_RULE, blocked.matchedRule());
                }
                // 拦截口径：仅黑名单与自定义拦截（BLOCK_NXDOMAIN）计入 dns.query.blocked；
                // 白名单不拦截、重写（REWRITE_A/AAAA、CUSTOM_CNAME）属改写而非拦截，均不计入。
                boolean blockNxdomain = blocked.action().type() == FilterActionType.BLOCK_NXDOMAIN;
                exchange.attribute(ATTR_BLOCKED, blockNxdomain);
                // 过滤命中（拦截或重写）都不回源，统一排除在缓存命中率统计之外。
                exchange.attribute(ATTR_FILTER_BLOCKED,
                        blocked.action().type() != FilterActionType.PASS);
                if (blockNxdomain) {
                    metrics.incrementCounter("dns.query.blocked");
                } else {
                    metrics.incrementCounter("dns.query.rewritten");
                }
                if (blocked.action().type() == FilterActionType.CUSTOM_CNAME) {
                    return completeCname(exchange, current, blocked, start);
                }
                DnsResponse filterResponse = buildFilterResponse(current, blocked);
                return CompletableFuture.completedFuture(
                        finish(exchange, current, filterResponse, start));
            }
            if (filterResult instanceof FilterResult.Allowed allowed
                    && allowed.matchedRule() != null) {
                exchange.attribute(ATTR_MATCHED_RULE, allowed.matchedRule());
                metrics.incrementCounter("dns.query.filter.allow");
            }
        }

        String cacheKey = current.normalizedQname() + "|" + current.qtype().name();
        DnsResponse cached = cache == null ? null : cache.get(cacheKey);
        if (cached != null) {
            metrics.incrementCounter("dns.query.cache.hit");
            DnsResponse hit = new DnsResponse(current.id(), cached.rcode(), cached.answers(),
                    true, cached.upstreamAddress(), 0);
            return CompletableFuture.completedFuture(finish(exchange, current, hit, start));
        }

        return resolver.apply(current)
                .thenApply(response -> {
                    if (cache != null && isCacheable(response.rcode())) {
                        cache.put(cacheKey, response, minTtlSeconds(response));
                    }
                    return finish(exchange, current, response, start);
                })
                .exceptionally(ex -> finish(exchange, current,
                        DnsResponse.error(current.id(), DnsErrorCode.UPSTREAM_FAILURE), start));
    }

    /**
     * CNAME 重写补全：A/AAAA 查询命中 CNAME 重写时，除回出 CNAME 外，
     * 再向上游查询一次目标域名并把其地址记录一并返回，客户端无需二次解析
     * （Windows nslookup 对只含 CNAME 的响应不会显示地址，表现为"无法访问"）。
     */
    private CompletionStage<DnsResponse> completeCname(DnsExchange exchange, DnsRequest request,
                                                       FilterResult.Blocked blocked, long start) {
        FilterAction action = blocked.action();
        ResolvedRecord cnameRecord = ResponseFactory.cname(
                request.normalizedQname(), action.ttl(), action.value());
        boolean addressQuery = request.qtype() == RecordType.A
                || request.qtype() == RecordType.AAAA;
        // 非地址查询或本轮已跟随过一次：只回 CNAME，避免对目标域名的递归重写
        if (!addressQuery || resolver == null
                || Boolean.TRUE.equals(exchange.attribute(ATTR_CNAME_FOLLOWED))) {
            return CompletableFuture.completedFuture(finish(exchange, request,
                    ResponseFactory.noerror(request.id(), cnameRecord), start));
        }
        exchange.attribute(ATTR_CNAME_FOLLOWED, Boolean.TRUE);
        DnsRequest followRequest = new DnsRequest(
                request.id(),
                request.clientAddress(),
                action.value() + ".",
                request.qtype(),
                true,
                System.currentTimeMillis(),
                DnsQueryBuilder.build(action.value(), request.qtype()));
        return resolver.apply(followRequest).handle((followed, error) -> {
            List<ResolvedRecord> answers = new ArrayList<>();
            answers.add(cnameRecord);
            String upstreamAddress = action.value();
            if (error == null && followed != null
                    && followed.rcode() == DnsErrorCode.NOERROR) {
                for (ResolvedRecord record : followed.answers()) {
                    // 只保留 CNAME 链与同类型地址，避免把无关类型塞进应答
                    if (record.type() == request.qtype()
                            || record.type() == RecordType.CNAME) {
                        answers.add(record);
                    }
                }
                if (followed.upstreamAddress() != null) {
                    upstreamAddress = followed.upstreamAddress();
                }
            }
            return finish(exchange, request, new DnsResponse(request.id(), DnsErrorCode.NOERROR,
                    answers, false, upstreamAddress, 0), start);
        });
    }

    private DnsResponse buildFilterResponse(DnsRequest request, FilterResult.Blocked blocked) {
        FilterAction action = blocked.action();
        String qname = request.normalizedQname();
        return switch (action.type()) {
            case BLOCK_NXDOMAIN -> ResponseFactory.nxdomain(request.id());
            case REWRITE_A -> request.qtype() == RecordType.A
                    ? ResponseFactory.noerror(request.id(),
                    ResponseFactory.a(qname, action.ttl(), action.value()))
                    : ResponseFactory.noerror(request.id());
            case REWRITE_AAAA -> request.qtype() == RecordType.AAAA
                    ? ResponseFactory.noerror(request.id(),
                    ResponseFactory.aaaa(qname, action.ttl(), action.value()))
                    : ResponseFactory.noerror(request.id());
            case CUSTOM_CNAME -> ResponseFactory.noerror(request.id(),
                    ResponseFactory.cname(qname, action.ttl(), action.value()));
            case PASS -> DnsResponse.blocked(request.id());
        };
    }

    /** 仅 NOERROR 与 NXDOMAIN 可缓存；SERVFAIL/REFUSED/UPSTREAM 系等瞬态错误不入缓存，防止污染。 */
    private boolean isCacheable(DnsErrorCode rcode) {
        return rcode == DnsErrorCode.NOERROR || rcode == DnsErrorCode.NXDOMAIN;
    }

    private long minTtlSeconds(DnsResponse response) {
        long min = -1;
        for (var record : response.answers()) {
            if (min < 0 || record.ttl() < min) {
                min = record.ttl();
            }
        }
        return min;
    }

    private RequestOutcome applyRequestFilters(DnsRequest request) {
        DnsRequest current = request;
        for (DnsRequestFilter filter : requestFilters) {
            RequestFilterDecision decision = filter.filter(current);
            if (decision instanceof RequestFilterDecision.Drop) {
                return new RequestOutcome(current, null, true);
            }
            if (decision instanceof RequestFilterDecision.Respond respond) {
                return new RequestOutcome(current, respond.response(), false);
            }
            if (decision instanceof RequestFilterDecision.Continue continueDecision) {
                current = continueDecision.request();
            }
        }
        return new RequestOutcome(current, null, false);
    }

    private record RequestOutcome(DnsRequest request, DnsResponse shortCircuit, boolean dropped) {
    }

    private DnsResponse finish(DnsExchange exchange, DnsRequest request,
                               DnsResponse response, long startMs) {
        long elapsed = System.currentTimeMillis() - startMs;
        metrics.recordLatency("dns.query.latency", elapsed);
        Object protocol = exchange.attribute(DnsServerHandler.ATTR_TRANSPORT_PROTOCOL);
        String transport = "";
        if (protocol instanceof String name && !name.isBlank()) {
            transport = name;
            metrics.incrementCounter("dns.protocol", name);
        }
        DnsResponse enriched = new DnsResponse(
                response.requestId(), response.rcode(), response.answers(),
                response.fromCache(), response.upstreamAddress(), elapsed);
        for (DnsResponseFilter filter : responseFilters) {
            ResponseFilterDecision decision = filter.filter(request, enriched);
            if (decision instanceof ResponseFilterDecision.Drop) {
                metrics.incrementCounter("dns.response.dropped");
                exchange.drop();
                return null;
            }
            if (decision instanceof ResponseFilterDecision.Continue continueDecision) {
                enriched = continueDecision.response();
            }
        }
        exchange.setResponse(enriched);
        if (queryLogWriter != null) {
            Object rule = exchange.attribute(ATTR_MATCHED_RULE);
            Object blockedFlag = exchange.attribute(ATTR_BLOCKED);
            queryLogWriter.append(new QueryLogEntry(
                    startMs, request.clientAddress(), request.qname(), request.qtype().name(),
                    enriched.rcode().name(),
                    blockedFlag instanceof Boolean b ? b : enriched.rcode() == DnsErrorCode.FILTERED,
                    enriched.fromCache(), enriched.upstreamAddress(), elapsed,
                    rule == null ? "" : String.valueOf(rule),
                    transport, answersSummary(enriched.answers())));
        }
        return enriched;
    }

    /** 应答记录摘要：每条 "TYPE value"，以 "; " 分隔；无应答返回空串。 */
    private static String answersSummary(List<ResolvedRecord> answers) {
        if (answers == null || answers.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (ResolvedRecord answer : answers) {
            if (sb.length() > 0) {
                sb.append("; ");
            }
            sb.append(answer.type().name()).append(' ').append(answer.value());
        }
        return sb.toString();
    }
}
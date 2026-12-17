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
import com.example.dns.filter.FilterStage;
import com.example.dns.filter.client.ClientMatcher;
import com.example.dns.logging.QueryLogEntry;
import com.example.dns.logging.QueryLogWriter;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.plugin.DnsRequestFilter;
import com.example.dns.plugin.DnsResponseFilter;
import com.example.dns.plugin.RequestFilterDecision;
import com.example.dns.plugin.ResponseFilterDecision;
import com.example.dns.proxy.dga.AiAllowlistUpdater;
import com.example.dns.proxy.dga.AiDgaFilterHandler;

import com.example.dns.storage.ErrorLogService;
import com.example.dns.storage.SlowLogService;
import com.example.dns.upstream.routing.DomainMatcher;
import com.example.dns.zone.ZoneResolver;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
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
    static final String ATTR_CAUSE_TYPE = "querylog.causeType";
    static final String ATTR_BLOCKED = "querylog.blocked";
    /** 过滤引擎命中（拦截或重写）：两者均不回源，缓存命中率统计须排除。 */
    static final String ATTR_FILTER_BLOCKED = "querylog.filterBlocked";
    /** 标记本轮已跟随过 CNAME 重写目标，防止目标再次命中重写规则造成递归。 */
    static final String ATTR_CNAME_FOLLOWED = "querylog.cnameFollowed";
    /** P0-6：本轮递归 ACL 拒绝标记，{@link #finish} 据此把 RA 校准为 0。 */
    static final String ATTR_RECURSION_ACL_DENIED = "querylog.recursionAclDenied";

    private final FilterEngine filterEngine;
    private volatile DnsCache cache;
    private volatile Function<DnsRequest, CompletionStage<DnsResponse>> resolver;
    /**
     * 域名分流匹配树供应器（阶段二受信路由短路预判；可 null=未注入）。
     * 用 Supplier 而非实例：转发器重建或分流规则热更新都会换树，查询时取当前树。
     */
    private volatile java.util.function.Supplier<DomainMatcher> domainMatcherSupplier;
    /**
     * 本地 Zone 权威解析入口：缓存未命中后、Split DNS/上游转发前拦截。
     * 为 null 表示未启用；内部快照由 ZoneManager 负责热替换，本字段本身无需重建。
     */
    private volatile ZoneResolver zoneResolver;
    private final List<DnsRequestFilter> requestFilters;
    private final List<DnsResponseFilter> responseFilters;
    private final QueryLogWriter queryLogWriter;
    private final MetricsRegistry metrics;
    /**
     * 慢日志入口：命中时只投递 {@code SlowLogRecord} 轻量记录（域名/类型/耗时/时间/客户端 IP），
     * 后台线程异步落盘；为 null 表示未启用 SQLite。
     */
    private volatile SlowLogService slowLogService;
    /** 错误日志入口：上游失败等异常按阈值异步落盘；为 null 表示未启用。 */
    private volatile ErrorLogService errorLogService;
    /**
     * AI 疑似 DGA 观察入口：过滤引擎未命中后、缓存/上游转发前调用，仅对超阈值域名
     * 异步落盘，<b>绝不修改响应报文、绝不拦截</b>；为 null 表示未启用。
     */
    private volatile AiDgaFilterHandler aiDgaHandler;
    /**
     * 全局递归开关（{@code server.recursionEnabled}，默认 true）：
     * 控制本网关是否作为递归服务器对外提供外部解析。false 时未命中本地 Zone 的
     * 查询直接返回 REFUSED，且所有非权威应答的 RA 位强制为 0。
     * volatile 保证 Web 管理端热更新后的立即可见性。
     */
    private volatile boolean recursionEnabled = true;
    /** P0-6：合规递归 ACL 是否启用（仅 level2Enabled=true 时由网关置 true）。 */
    private volatile boolean recursionAclEnabled;
    /** P0-6：allowRecursion CIDR 匹配器；空配置时为 null（合规开启时按全部拒绝）。 */
    private volatile ClientMatcher recursionAcl;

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

    /**
     * 注入/替换本地 Zone 解析器；传 null 表示关闭本地权威解析。
     *
     * <p>Zone 数据本身的热更新由 {@link ZoneResolver} 背后的 {@code ZoneManager}
     * 通过 volatile 快照完成，不需要重新注入本字段。</p>
     */
    public void setZoneResolver(ZoneResolver newZoneResolver) {
        this.zoneResolver = newZoneResolver;
    }

    /**
     * 注入慢日志服务（SQLite 启用时由网关调用）；传 null 表示关闭慢日志采集。
     *
     * <p>热路径只在 {@link #finish} 中做一次阈值比较 + 非阻塞入队，
     * 不在这里做任何 IO。</p>
     *
     * @param service 慢日志服务
     */
    public void setSlowLogService(SlowLogService service) {
        this.slowLogService = service;
    }

    /**
     * 注入错误日志服务（SQLite 启用时由网关调用）；传 null 表示关闭错误日志采集。
     *
     * @param service 错误日志服务
     */
    public void setErrorLogService(ErrorLogService service) {
        this.errorLogService = service;
    }

    /**
     * 注入 AI 疑似 DGA 观察拦截器（{@code filter.aiDgaEnabled=true} 且 SQLite 可用时由网关调用）。
     * 传 null 表示关闭。热路径只做一次推理 + 阈值比较 + 非阻塞入队，绝不同步写盘、绝不改响应。
     *
     * @param handler 观察拦截器
     */
    public void setAiDgaHandler(AiDgaFilterHandler handler) {
        this.aiDgaHandler = handler;
    }

    /**
     * 热更新全局递归开关（{@code server.recursionEnabled}，由网关在 server 段
     * 配置变更时调用）。
     *
     * <p>true：未命中本地 Zone 的查询正常走上游转发，外部解析应答 RA=1；
     * false：未命中 Zone 的查询直接返回 REFUSED（RFC 1034 §6.2 标准行为），
     * 缓存中的上游数据不再对外服务，非权威应答 RA=0。命中本地 Zone 的权威
     * 应答不受本开关影响，RA 恒为 0。</p>
     *
     * @param enabled 全局递归开关
     */
    public void setRecursionEnabled(boolean enabled) {
        this.recursionEnabled = enabled;
    }

    /**
     * P0-6 等保二级递归 ACL：由网关在启动/合规或 server 配置热更新时调用。
     *
     * @param enabled 仅 {@code compliance.level2Enabled=true} 时为 true
     * @param acl     allowRecursion 的 CIDR 匹配器；null 表示白名单为空（合规开启时全部拒绝）
     */
    public void setRecursionAcl(boolean enabled, ClientMatcher acl) {
        this.recursionAclEnabled = enabled;
        this.recursionAcl = acl;
    }

    /**
     * 判断当前查询是否允许递归。调用位置为 {@link #resolveTrusted} 的递归判定之前，
     * 每次非 Zone 查询最多执行一次 CIDR 匹配；{@code recursionEnabled=false} 时短路，
     * 不进行任何 ACL 匹配（全局关闭优先）。
     */
    private boolean recursionAllowed(DnsRequest request) {
        if (!recursionEnabled) {
            return false;
        }
        if (!recursionAclEnabled) {
            return true;
        }
        ClientMatcher acl = recursionAcl;
        return acl != null && acl.matches(request.clientAddress());
    }

    /**
     * 注入域名分流匹配树供应器（阶段二受信路由短路）：命中分流的未知流量直连指定上游、
     * 跳过 AI 检测。传 null 表示不做分流预判（仍由转发器内部完成实际分流）。
     */
    public void setDomainMatcherSupplier(java.util.function.Supplier<DomainMatcher> supplier) {
        this.domainMatcherSupplier = supplier;
    }

    /** AI 判定命中出口：落 blocked/causeType/matchedRule 口径、计指标并短路返回。 */
    private CompletionStage<DnsResponse> handleAiVerdict(DnsExchange exchange, DnsRequest request,
                                                         AiDgaFilterHandler.Verdict verdict,
                                                         long start) {
        exchange.attribute(ATTR_BLOCKED, true);
        exchange.attribute(ATTR_FILTER_BLOCKED, true);
        exchange.attribute(ATTR_MATCHED_RULE, verdict.matchedRule());
        exchange.attribute(ATTR_CAUSE_TYPE, verdict.causeType());
        metrics.incrementCounter("dns.query.blocked");
        metrics.incrementCounter("dns.query.ai.blocked");
        return CompletableFuture.completedFuture(
                finish(exchange, request, verdict.response(), start));
    }

    /**
     * 受信/回源解析路径（阶段一白名单放行与阶段四共用）：Zone → 缓存 → 上游。
     *
     * <p>{@code skipZone=true} 表示本地 Zone 已在阶段二查过（未命中），避免非白名单流量
     * 重复查询；白名单放行走 {@code skipZone=false}，同样享受本地权威优先。</p>
     */
    private CompletionStage<DnsResponse> resolveTrusted(DnsExchange exchange, DnsRequest request,
                                                        long start, boolean skipZone) {
        String cacheKey = request.normalizedQname() + "|" + request.qtype().name();
        if (!skipZone && zoneResolver != null) {
            Optional<DnsResponse> zone = zoneResolver.resolve(request);
            if (zone.isPresent()) {
                metrics.incrementCounter("dns.query.zone.hit");
                return CompletableFuture.completedFuture(
                        finish(exchange, request, zone.get(), start));
            }
            metrics.incrementCounter("dns.query.zone.miss");
        }
        // P0-6 唯一热路径插入点：递归判定前至多一次 CIDR 匹配（合规关闭时短路，不匹配）。
        // 必须在缓存读取前判定，否则未授权客户端可能通过缓存命中绕过 ACL。
        boolean recursionAllowed = recursionAllowed(request);
        // 递归关闭/ACL 未授权时，缓存内容全部来自上游转发，不属于权威数据，不再对外服务
        DnsResponse cached = cache != null && recursionAllowed ? cache.get(cacheKey) : null;
        if (cached != null) {
            metrics.incrementCounter("dns.query.cache.hit");
            DnsResponse hit = new DnsResponse(request.id(), cached.rcode(), cached.answers(),
                    true, cached.upstreamAddress(), 0, cached.authoritative());
            // RA 交给 finish() 出口按全局开关重新校准，避免缓存对象携带过期标志位
            return CompletableFuture.completedFuture(finish(exchange, request, hit, start));
        }
        if (!recursionEnabled) {
            return CompletableFuture.completedFuture(
                    finish(exchange, request,
                            DnsResponse.error(request.id(), DnsErrorCode.REFUSED), start));
        }
        if (!recursionAllowed) {
            metrics.incrementCounter("dns.query.recursion.refused");
            exchange.attribute(ATTR_RECURSION_ACL_DENIED, true);
            return CompletableFuture.completedFuture(
                    finish(exchange, request,
                            DnsResponse.error(request.id(), DnsErrorCode.REFUSED), start));
        }
        return resolver.apply(request)
                .thenApply(response -> {
                    if (cache != null && isCacheable(response.rcode())) {
                        cache.put(cacheKey, response, minTtlSeconds(response));
                    }
                    return finish(exchange, request, response, start);
                })
                .exceptionally(ex -> {
                    recordUpstreamFailure(request, ex);
                    return finish(exchange, request,
                            DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_FAILURE), start);
                });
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

        // ====================================================================
        // 威胁判定流水线：严格「命中即短路」的顺序 if-return 结构
        //   阶段一 受信/黑白名单：1 本地白 → 2 本地黑 → 3 云端白 → 4 云端黑
        //   阶段二 受信路由短路：本地 Zone / 域名分流（Split DNS）
        //   阶段三 AI 威胁检测：DGA → C2/隧道硬规则（受 OBSERVE 接管）
        //   阶段四 正常回源：缓存 → 上游
        // 任一阶段命中即 return，绝不向下穿透。
        // ====================================================================

        // ---------- 阶段一 1：本地白名单 → 命中即放行 ----------
        if (filterEngine != null) {
            FilterResult localAllow = filterEngine.evaluateStage(current, FilterStage.LOCAL_ALLOWLIST);
            if (localAllow instanceof FilterResult.Allowed allowed && allowed.matchedRule() != null) {
                exchange.attribute(ATTR_MATCHED_RULE, allowed.matchedRule());
                metrics.incrementCounter("dns.query.filter.allow");
                return resolveTrusted(exchange, current, start, false);
            }
        }
        // ---------- 阶段一 2：本地黑名单（含本地重写）→ 命中即拦截/改写 ----------
        if (filterEngine != null) {
            FilterResult localRules = filterEngine.evaluateStage(current, FilterStage.LOCAL_RULES);
            if (localRules instanceof FilterResult.Blocked blocked) {
                return respondFilteredBlock(exchange, current, blocked, "LOCAL_BLACKLIST", start);
            }
        }
        // ---------- 阶段一 3：云端/AI 白名单 → 命中即放行 ----------
        // 两个来源同层：过滤引擎的下发白名单组（dynamic-allowlist）+ AiAllowlistUpdater 后缀集合
        AiDgaFilterHandler aiDga = aiDgaHandler;
        AiAllowlistUpdater aiAllowlist = aiDga == null ? null : aiDga.allowlist();
        boolean cloudAllowHit = false;
        if (filterEngine != null) {
            FilterResult cloudAllow = filterEngine.evaluateStage(current, FilterStage.CLOUD_ALLOWLIST);
            if (cloudAllow instanceof FilterResult.Allowed allowed && allowed.matchedRule() != null) {
                exchange.attribute(ATTR_MATCHED_RULE, allowed.matchedRule());
                cloudAllowHit = true;
            }
        }
        if (!cloudAllowHit && aiAllowlist != null
                && aiAllowlist.matches(current.normalizedQname())) {
            exchange.attribute(ATTR_MATCHED_RULE, "AI 云白名单");
            cloudAllowHit = true;
        }
        if (cloudAllowHit) {
            metrics.incrementCounter("dns.query.filter.allow");
            return resolveTrusted(exchange, current, start, false);
        }
        // ---------- 阶段一 4：云端黑名单（强指令，无视 OBSERVE）→ 命中即拦截 ----------
        if (filterEngine != null) {
            FilterResult cloudRules = filterEngine.evaluateStage(current, FilterStage.CLOUD_RULES);
            if (cloudRules instanceof FilterResult.Blocked blocked) {
                return respondFilteredBlock(exchange, current, blocked, "API_BLACKLIST", start);
            }
        }

        // ---------- 阶段二：受信路由短路（本地 Zone / 域名分流）----------
        // 命中受信配置的请求直接进入解析/转发，绝不进入下方 AI 检测。
        if (zoneResolver != null) {
            Optional<DnsResponse> zone = zoneResolver.resolve(current);
            if (zone.isPresent()) {
                metrics.incrementCounter("dns.query.zone.hit");
                return CompletableFuture.completedFuture(
                        finish(exchange, current, zone.get(), start));
            }
            metrics.incrementCounter("dns.query.zone.miss");
        }
        java.util.function.Supplier<DomainMatcher> matcherSupplier = this.domainMatcherSupplier;
        DomainMatcher matcher = matcherSupplier == null ? null : matcherSupplier.get();
        if (matcher != null && matcher.match(current.normalizedQname()) != null) {
            // 域名分流（Split DNS）命中：直连指定上游，跳过 AI 检测
            metrics.incrementCounter("dns.query.routing.hit");
            return resolveTrusted(exchange, current, start, true);
        }

        // ---------- 阶段三：AI-DGA 推理（仅未知流量兜底）----------
        if (aiDga != null) {
            AiDgaFilterHandler.Verdict verdict = aiDga.inspectVerdict(current);
            if (verdict != null) {
                return handleAiVerdict(exchange, current, verdict, start);
            }
        }

        // ---------- 阶段四：正常回源（缓存 → 上游；Zone 已在阶段二查过）----------
        return resolveTrusted(exchange, current, start, true);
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
        // B1（P0-6 绕过封堵）：CNAME 补全跟随上游前复用与 resolveTrusted 同一
        // recursionAllowed 判定——未授权源（递归 ACL）或全局递归关闭时仅返回本地
        // CNAME，绝不发起上游递归，封死经 CUSTOM_CNAME 旁路绕过 ACL/recursionEnabled
        // 的路径。开销：2 次 volatile boolean 读 + 至多 1 次 CIDR 前缀匹配（<1µs），
        // 且仅在「CUSTOM_CNAME 命中且 A/AAAA 查询」分支执行，不进查询主干热路径。
        if (!recursionAllowed(request)) {
            if (recursionEnabled && recursionAclEnabled) {
                // 拒绝原因为 ACL 未授权（非全局关闭）：与 resolveTrusted 同口径
                // 计数并置拒绝标记，finish 出口据此把 RA 校准为 0
                metrics.incrementCounter("dns.query.recursion.refused");
                exchange.attribute(ATTR_RECURSION_ACL_DENIED, true);
            }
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

    /**

     * 过滤层命中（第 2 层本地黑名单/重写、第 4 层云端黑名单）的统一出口：
     * 落日志口径、记指标、按动作构造响应，CUSTOM_CNAME 走补全链路。
     *
     * @param causeType 拦截来源：本地规则 → {@code LOCAL_BLACKLIST}、
     *                  云端下发 → {@code API_BLACKLIST}（按判定层级而非组名区分，
     *                  避免 API 规则源组被误记为本地）
     */
    private CompletionStage<DnsResponse> respondFilteredBlock(DnsExchange exchange,
                                                              DnsRequest request,
                                                              FilterResult.Blocked blocked,
                                                              String causeType, long start) {
        if (blocked.matchedRule() != null) {
            exchange.attribute(ATTR_MATCHED_RULE, blocked.matchedRule());
        }
        exchange.attribute(ATTR_CAUSE_TYPE, causeType);
        // 拦截口径：仅黑名单与自定义拦截（BLOCK_NXDOMAIN）计入 dns.query.blocked；
        // 白名单不拦截、重写（REWRITE_A/AAAA、CUSTOM_CNAME）属改写而非拦截，均不计入。
        boolean blockNxdomain = blocked.action().type() == FilterActionType.BLOCK_NXDOMAIN;
        exchange.attribute(ATTR_BLOCKED, blockNxdomain);
        // 过滤命中（拦截或重写）都不回源，统一排除在缓存命中率统计之外。
        exchange.attribute(ATTR_FILTER_BLOCKED, blocked.action().type() != FilterActionType.PASS);
        if (blockNxdomain) {
            metrics.incrementCounter("dns.query.blocked");
        } else {
            metrics.incrementCounter("dns.query.rewritten");
        }
        if (blocked.action().type() == FilterActionType.CUSTOM_CNAME) {
            return completeCname(exchange, request, blocked, start);
        }
        DnsResponse filterResponse = buildFilterResponse(request, blocked);
        return CompletableFuture.completedFuture(
                finish(exchange, request, filterResponse, start));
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

    /**
     * 响应出口：所有分支（请求短路、过滤命中、缓存命中、Zone 权威命中、上游转发、
     * 错误兜底）在返回客户端前的唯一汇聚点。
     *
     * <p>这里执行<b>最后一道 RA 标志位校准</b>（RFC 1034 §6.2）：上游数据可能已被
     * 缓存并在后续请求中复用同一 {@link DnsResponse} 对象，因此绝不能在上游刚拿到
     * 数据时就定死 RA——必须在本出口根据「是否命中 Zone（authoritative）」与
     * 「全局递归开关（recursionEnabled）」重新计算，保证无论数据来自缓存还是
     * 实时转发，编码发出的 RA 位都绝对准确：</p>
     * <ul>
     *   <li>{@code authoritative=true}（本地 Zone 权威/部分权威，含 CNAME 跨界）：
     *       RA 强制 0，与 AA=1 原有逻辑并存；</li>
     *   <li>{@code authoritative=false}（外部解析/拒绝应答）：RA = recursionEnabled。</li>
     * </ul>
     * <p>AA 位沿用原值不重算，不破坏既有权威标志逻辑；编码层
     * {@code DnsjavaCodec#encodeResponse} 仅按本校准结果做 setFlag/unsetFlag
     * 位运算，不重建 Header。</p>
     */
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
        boolean authoritative = response.authoritative();
        boolean aclDenied = Boolean.TRUE.equals(exchange.attribute(ATTR_RECURSION_ACL_DENIED));
        boolean recursionAvailable = !authoritative && recursionEnabled && !aclDenied;
        DnsResponse enriched = new DnsResponse(
                response.requestId(), response.rcode(), response.answers(),
                response.fromCache(), response.upstreamAddress(), elapsed,
                authoritative, recursionAvailable);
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
        // 慢日志：热路径只读一次阈值 AtomicReference + 非阻塞 offer，绝不同步写盘。
        // 只传五个标量，不把 DnsRequest/DnsResponse/报文缓冲区放入队列。
        SlowLogService slow = slowLogService;
        if (slow != null) {
            slow.maybeRecord(startMs, request.clientAddress(), request.normalizedQname(),
                    request.qtype().name(), elapsed);
        }
        if (queryLogWriter != null) {
            Object rule = exchange.attribute(ATTR_MATCHED_RULE);
            Object blockedFlag = exchange.attribute(ATTR_BLOCKED);
            Object causeTypeAttr = exchange.attribute(ATTR_CAUSE_TYPE);
            queryLogWriter.append(new QueryLogEntry(
                    startMs, request.clientAddress(), request.qname(), request.qtype().name(),
                    enriched.rcode().name(),
                    blockedFlag instanceof Boolean b ? b : enriched.rcode() == DnsErrorCode.FILTERED,
                    enriched.fromCache(), enriched.upstreamAddress(), elapsed,
                    rule == null ? "" : String.valueOf(rule),
                    transport, answersSummary(enriched.answers()),
                    causeTypeAttr instanceof String s ? s : ""));
        }
        return enriched;
    }

    /**
     * 上游失败时记录一条错误日志；只提取异常类名与短消息，不保存堆栈或响应对象。
     *
     * @param request 当前查询
     * @param error   CompletableFuture 包装的异常
     */
    private void recordUpstreamFailure(DnsRequest request, Throwable error) {
        ErrorLogService service = errorLogService;
        if (service == null) {
            return;
        }
        Throwable cause = unwrapCompletion(error);
        String message = "upstream failure: " + request.normalizedQname()
                + " " + request.qtype().name()
                + " - " + abbreviate(cause.getMessage(), 512);
        service.error(cause.getClass().getSimpleName(), message);
    }

    /** 剥离 CompletionException/ExecutionException 包装，取根因。 */
    private static Throwable unwrapCompletion(Throwable error) {
        Throwable current = error;
        while ((current instanceof java.util.concurrent.CompletionException
                || current instanceof java.util.concurrent.ExecutionException)
                && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    /** 字符串截断：错误消息落盘前限制长度。 */
    private static String abbreviate(String value, int max) {
        if (value == null) {
            return "";
        }
        String trimmed = value.trim();
        return trimmed.length() <= max ? trimmed : trimmed.substring(0, max) + "...";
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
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

package com.example.dns.upstream;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.routing.DomainMatcher;
import com.example.dns.upstream.routing.DomainRoutingRule;
import com.example.dns.upstream.selector.FailoverSelector;
import com.example.dns.upstream.selector.PrioritySelector;
import com.example.dns.upstream.selector.RandomSelector;
import com.example.dns.upstream.selector.RoundRobinSelector;
import com.example.dns.upstream.selector.SequentialSelector;
import com.example.dns.upstream.selector.UpstreamSelector;
import com.example.dns.upstream.state.UpstreamStateRegistry;
import com.example.dns.upstream.transport.TransportFactory;
import com.example.dns.upstream.transport.UpstreamTransport;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

/**
 * 上游转发核心：DnsUpstreamProvider 之上的执行引擎，
 * 实现 {@code Function<DnsRequest, CompletionStage<DnsResponse>>}，可直接注入 DnsHandlerPipeline。
 *
 * 处理链：并发闸门（Semaphore 快速拒绝）→ 选择策略给出候选顺序 →
 * 逐候选 exchange（含单上游重试）→ 成功返回 / 熔断记录 / 故障切换 →
 * 全部失败按最后错误降级（可重试 rcode 优先透传，否则 SERVFAIL 族）。
 *
 * 执行模型：虚拟线程（每查询一任务），传输层同步阻塞；整体 deadline 用 orTimeout 兜底。
 */
public final class UpstreamForwarder
        implements Function<DnsRequest, CompletionStage<DnsResponse>>, AutoCloseable {

    private static final ExecutorService DEFAULT_EXECUTOR =
            Executors.newVirtualThreadPerTaskExecutor();

    /** 同时查询专用执行器：与调用方 executor 隔离，避免单线程 executor 下子任务互相等待。 */
    private static final ExecutorService PARALLEL_EXECUTOR =
            Executors.newVirtualThreadPerTaskExecutor();

    private final UpstreamConfig config;
    private final List<UpstreamCandidate> candidates;
    private final UpstreamSelector selector;
    private final UpstreamMessageParser parser = new UpstreamMessageParser();
    private final ExecutorService executor;
    private final boolean ownsExecutor;
    private final Semaphore concurrency;
    private final UpstreamStats stats = new UpstreamStats();
    private final MetricsRegistry metrics;
    private final RttRecorder rttRecorder;

    /**
     * 域名分流匹配树（热更新零锁）：查询路径无锁读 {@code AtomicReference}，
     * 重建在后台单线程完成后经 {@code set} 原子替换，主查询链路严禁出现 synchronized。
     */
    private final AtomicReference<DomainMatcher> domainMatcherRef =
            new AtomicReference<>(DomainMatcher.empty());
    /** 当前生效的分流规则（含专属传输通道与熔断器）；替换成功后用于关闭旧通道。 */
    private volatile List<DomainRoutingRule> routedRules = List.of();
    /** 分流规则后台构建线程：单线程串行保证多次热更新按提交顺序生效。 */
    private final ExecutorService routingBuilder = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "domain-routing-builder");
        thread.setDaemon(true);
        return thread;
    });

    /** RTT 打点回调：网络请求成功返回后调用；允许为 null（不启用动态调度）。 */
    @FunctionalInterface
    public interface RttRecorder {
        void record(UpstreamCandidate candidate, double rttMillis);
    }

    public UpstreamForwarder(UpstreamConfig config) {
        this(config, null, DEFAULT_EXECUTOR, false);
    }

    public UpstreamForwarder(UpstreamConfig config, MetricsRegistry metrics) {
        this(config, metrics, DEFAULT_EXECUTOR, false);
    }

    public UpstreamForwarder(UpstreamConfig config, ExecutorService executor, boolean ownsExecutor) {
        this(config, null, executor, ownsExecutor);
    }

    public UpstreamForwarder(UpstreamConfig config, MetricsRegistry metrics,
                             ExecutorService executor, boolean ownsExecutor) {
        this(config, createCandidates(config), null, metrics, executor, ownsExecutor, null);
    }

    /**
     * 动态调度装配入口：由调用方提供候选列表（与调度器共享同一批 {@link UpstreamHealth} 实例）
     * 与选择器；超时、重试、并发闸门逻辑与既有构造器完全一致。
     *
     * @param config      上游配置（超时/重试/并发上限仍从这里读取）
     * @param candidates  已创建的候选列表；为 null/空时回退到内部构建
     * @param selector    选择器；为 null 时按 {@code config.strategy()} 创建原策略
     * @param metrics     指标注册表，可为 null
     * @param rttRecorder RTT 打点回调，可为 null
     */
    public UpstreamForwarder(UpstreamConfig config, List<UpstreamCandidate> candidates,
                             UpstreamSelector selector, MetricsRegistry metrics,
                             RttRecorder rttRecorder) {
        this(config, candidates, selector, metrics, DEFAULT_EXECUTOR, false, rttRecorder);
    }

    public UpstreamForwarder(UpstreamConfig config, List<UpstreamCandidate> candidates,
                             UpstreamSelector selector, MetricsRegistry metrics,
                             ExecutorService executor, boolean ownsExecutor,
                             RttRecorder rttRecorder) {
        this.config = Objects.requireNonNull(config, "config");
        this.metrics = metrics;
        this.executor = Objects.requireNonNull(executor, "executor");
        this.ownsExecutor = ownsExecutor;
        this.rttRecorder = rttRecorder;
        this.concurrency = new Semaphore(config.maxConcurrent());
        List<UpstreamCandidate> effective = (candidates == null || candidates.isEmpty())
                ? createCandidates(config) : candidates;
        this.candidates = List.copyOf(effective);
        this.selector = selector != null ? selector : defaultSelector(config, this.candidates);
    }

    /**
     * 按配置构建候选：每条上游一个传输通道 + 一个独立的 {@link UpstreamHealth}。
     * 装配方与 {@link #UpstreamForwarder(UpstreamConfig, List, UpstreamSelector, MetricsRegistry, RttRecorder)}
     * 必须共用同一批候选对象，否则熔断状态与 RTT 打点会分裂到两套实例上。
     */
    public static List<UpstreamCandidate> createCandidates(UpstreamConfig config) {
        return createCandidates(config, null);
    }

    /**
     * 热更新装配入口：熔断器按 {@link UpstreamStateRegistry} 复用，transport 每次重建
     * （旧转发器 close 会关闭旧通道，复用通道会拿到已关闭对象）。
     *
     * @param registry 状态复用表；为 null 时每次全新构建（启动/测试默认行为）
     */
    public static List<UpstreamCandidate> createCandidates(UpstreamConfig config,
                                                           UpstreamStateRegistry registry) {
        Objects.requireNonNull(config, "config");
        List<UpstreamEndpoint> endpoints = config.endpoints();
        List<String> identities = registry == null
                ? null : UpstreamStateRegistry.identitiesOf(endpoints);
        List<UpstreamCandidate> built = new ArrayList<>(endpoints.size());
        for (int i = 0; i < endpoints.size(); i++) {
            UpstreamEndpoint endpoint = endpoints.get(i);
            UpstreamHealth health = registry == null
                    ? new UpstreamHealth(config.failureThreshold(), config.cooldownMs())
                    : registry.healthFor(identities.get(i),
                            config.failureThreshold(), config.cooldownMs());
            built.add(new UpstreamCandidate(
                    endpoint,
                    TransportFactory.create(endpoint),
                    health));
        }
        return List.copyOf(built);
    }

    private static UpstreamSelector defaultSelector(UpstreamConfig config,
                                                    List<UpstreamCandidate> candidates) {
        return switch (config.strategy()) {
            case SEQUENTIAL -> new SequentialSelector(candidates);
            case ROUND_ROBIN -> new RoundRobinSelector(candidates);
            case RANDOM -> new RandomSelector(candidates);
            // PARALLEL 不依赖候选顺序，使用顺序选择器保持配置原序
            case PARALLEL -> new SequentialSelector(candidates);
            case PRIORITY -> new PrioritySelector(candidates);
            case FAILOVER -> new FailoverSelector(candidates);
            // 趋势预测需要装配方注入 DynamicWeightedUpstreamSelector；
            // 未注入时退化为原有轮询语义，避免空构造器直接失败。
            case TREND_PREDICTION -> new RoundRobinSelector(candidates);
        };
    }

    @Override
    public CompletionStage<DnsResponse> apply(DnsRequest request) {
        return resolve(request);
    }

    /**
     * 热更新域名分流规则（零锁切换）：
     * 新匹配树在后台构建线程完整构建，构建成功后经 {@code AtomicReference.set}
     * 瞬间替换旧引用——构建期间查询继续使用旧树，切换对查询线程无锁无感知。
     * 构建失败时保留旧树继续服务并告警。旧规则的传输通道在替换后由后台线程关闭。
     */
    public void setDomainRouting(List<DomainRoutingRule> rules) {
        List<DomainRoutingRule> next = rules == null ? List.of() : List.copyOf(rules);
        routingBuilder.execute(() -> {
            DomainMatcher previous;
            try {
                DomainMatcher rebuilt = DomainMatcher.build(next);
                previous = domainMatcherRef.getAndSet(rebuilt);
                List<DomainRoutingRule> old = routedRules;
                routedRules = next;
                closeRulesQuietly(old);
                System.out.println("[HOT] 域名分流规则已热更新，共 " + next.size() + " 条");
            } catch (RuntimeException e) {
                System.err.println("[WARN] 域名分流规则构建失败，保留旧规则: " + e.getMessage());
            }
        });
    }

    /** 当前生效的分流匹配树（测试/观测用）。 */
    public DomainMatcher domainMatcher() {
        return domainMatcherRef.get();
    }

    /** 管理端一键重置：清零全部分流专属上游的熔断计数与冷却窗口。 */
    public void resetRoutingHealth() {
        for (DomainRoutingRule rule : routedRules) {
            try {
                rule.candidate().health().reset();
            } catch (RuntimeException ignored) {
                // 单条重置失败不影响其余规则
            }
        }
    }

    private static void closeRulesQuietly(List<DomainRoutingRule> rules) {
        for (DomainRoutingRule rule : rules) {
            try {
                rule.candidate().transport().close();
            } catch (RuntimeException ignored) {
                // 在途查询可能仍持有旧通道，关闭失败不影响新规则生效
            }
        }
    }

    public CompletionStage<DnsResponse> resolve(DnsRequest request) {
        stats.total.increment();
        if (metrics != null) {
            metrics.incrementCounter("dns.upstream.queries");
        }
        if (!concurrency.tryAcquire()) {
            stats.rejected.increment();
            return CompletableFuture.completedFuture(
                    DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_FAILURE));
        }
        CompletableFuture<DnsResponse> future = new CompletableFuture<>();
        executor.execute(() -> {
            try {
                future.complete(doResolve(request));
            } catch (RuntimeException e) {
                future.complete(DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_FAILURE));
            } finally {
                concurrency.release();
            }
        });
        return future
                .orTimeout(config.totalTimeoutMs(), TimeUnit.MILLISECONDS)
                .exceptionally(ex -> {
                    stats.timeouts.increment();
                    return DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_TIMEOUT);
                });
    }

    public UpstreamStats.Snapshot stats() {
        return stats.snapshot();
    }

    public UpstreamConfig config() {
        return config;
    }

    private DnsResponse doResolve(DnsRequest request) {
        byte[] wire = request.rawQuery();
        if (wire == null || wire.length < 12) {
            return DnsResponse.error(request.id(), DnsErrorCode.INTERNAL_ERROR);
        }
        // 域名分流：无锁查倒序匹配树；命中则绕过 SWRR/默认调度直连专属上游。
        // 专属上游已熔断时返回 null → 自动降级继续走默认调度引擎。
        DomainRoutingRule routed = domainMatcherRef.get().match(request.normalizedQname());
        if (routed != null) {
            DnsResponse routedResponse = resolveRouted(request, routed);
            if (routedResponse != null) {
                return routedResponse;
            }
        }
        List<UpstreamCandidate> ordered = selector.candidates(request);
        if (config.strategy() == LoadBalanceStrategy.PARALLEL) {
            return doResolveParallel(request, wire, ordered);
        }
        int maxAttempts = config.maxUpstreamAttempts() <= 0
                ? ordered.size()
                : Math.min(config.maxUpstreamAttempts(), ordered.size());

        int attempted = 0;
        boolean hadFailure = false;
        DnsResponse deferrableResponse = null;
        IOException lastIo = null;

        for (UpstreamCandidate candidate : ordered) {
            if (attempted >= maxAttempts) {
                break;
            }
            if (!candidate.health().allows()) {
                continue;
            }
            attempted++;
            DnsEndpointOutcome outcome = tryCandidate(request, wire, candidate);
            hadFailure = hadFailure || !outcome.success();
            if (outcome.success()) {
                if (hadFailure) {
                    stats.failover.increment();
                }
                stats.success.increment();
                return outcome.response();
            }
            if (outcome.response() != null) {
                deferrableResponse = outcome.response();
            }
            if (outcome.ioError() != null) {
                lastIo = outcome.ioError();
            }
        }

        stats.failed.increment();
        if (deferrableResponse != null) {
            return deferrableResponse;
        }
        if (lastIo instanceof SocketTimeoutException) {
            stats.timeouts.increment();
            return DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_TIMEOUT);
        }
        return DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_FAILURE);
    }

    /**
     * 分流直连专属上游：
     * 1. 独立超时——规则 timeoutMs 写入专属端点（默认 2000ms），到期直接返回
     *    UPSTREAM_TIMEOUT（管线映射为 SERVFAIL），绝不死等专属上游恢复；
     * 2. 熔断降级——专属熔断器 open 时返回 null，由调用方降级回默认调度引擎
     *    （SWRR/负载均衡/并行请求）分配节点；
     * 3. 失败即终——分流查询不重试其他上游、不 failover 默认池（未熔断的瞬时失败
     *    依旧如实返回错误，由连续失败计数推动熔断，熔断后自动降级）。
     *
     * @return 专属上游的应答；专属上游已熔断时返回 null（降级信号）
     */
    private DnsResponse resolveRouted(DnsRequest request, DomainRoutingRule rule) {
        UpstreamCandidate candidate = rule.candidate();
        if (!candidate.health().allows()) {
            stats.routedDegraded.increment();
            return null;
        }
        DnsEndpointOutcome outcome = tryCandidate(request, request.rawQuery(), candidate);
        if (outcome.success()) {
            stats.routedHits.increment();
            stats.success.increment();
            return outcome.response();
        }
        stats.failed.increment();
        if (outcome.response() != null) {
            // 专属上游返回的可重试 rcode（SERVFAIL/REFUSED 等）如实透传客户端
            return outcome.response();
        }
        if (outcome.ioError() instanceof SocketTimeoutException) {
            stats.timeouts.increment();
            return DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_TIMEOUT);
        }
        return DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_FAILURE);
    }

    /**
     * 同时查询：向所有健康上游并发发起同一查询，采用最先返回的成功应答；
     * 全部失败时按可重试 rcode / 超时 / 传输失败依次降级。并行子任务使用独立虚拟线程，
     * 避免调用方传入单线程 executor 时出现任务互相等待。
     */
    private DnsResponse doResolveParallel(DnsRequest request, byte[] wire,
                                          List<UpstreamCandidate> ordered) {
        List<UpstreamCandidate> targets = new ArrayList<>();
        for (UpstreamCandidate candidate : ordered) {
            if (!candidate.health().allows()) {
                continue;
            }
            targets.add(candidate);
            if (config.maxUpstreamAttempts() > 0
                    && targets.size() >= config.maxUpstreamAttempts()) {
                break;
            }
        }
        if (targets.isEmpty()) {
            stats.failed.increment();
            return DnsResponse.error(request.id(), DnsErrorCode.UPSTREAM_FAILURE);
        }

        CompletableFuture<DnsResponse> winner = new CompletableFuture<>();
        AtomicInteger pending = new AtomicInteger(targets.size());
        AtomicBoolean hadFailure = new AtomicBoolean();
        AtomicReference<DnsResponse> deferrable = new AtomicReference<>();
        AtomicReference<IOException> lastIo = new AtomicReference<>();

        for (UpstreamCandidate candidate : targets) {
            PARALLEL_EXECUTOR.execute(() -> {
                DnsEndpointOutcome outcome = tryCandidate(request, wire, candidate);
                if (outcome.success()) {
                    if (winner.complete(outcome.response())) {
                        if (hadFailure.get()) {
                            stats.failover.increment();
                        }
                        stats.success.increment();
                    }
                    return;
                }
                hadFailure.set(true);
                if (outcome.response() != null) {
                    deferrable.compareAndSet(null, outcome.response());
                }
                if (outcome.ioError() != null) {
                    lastIo.set(outcome.ioError());
                }
                if (pending.decrementAndGet() == 0 && !winner.isDone()) {
                    stats.failed.increment();
                    DnsResponse response = deferrable.get();
                    if (response != null) {
                        winner.complete(response);
                        return;
                    }
                    IOException ioError = lastIo.get();
                    if (ioError instanceof SocketTimeoutException) {
                        stats.timeouts.increment();
                        winner.complete(DnsResponse.error(request.id(),
                                DnsErrorCode.UPSTREAM_TIMEOUT));
                    } else {
                        winner.complete(DnsResponse.error(request.id(),
                                DnsErrorCode.UPSTREAM_FAILURE));
                    }
                }
            });
        }
        return winner.join();
    }

    private DnsEndpointOutcome tryCandidate(DnsRequest request, byte[] wire,
                                            UpstreamCandidate candidate) {
        UpstreamEndpoint endpoint = candidate.endpoint();
        long timeoutMs = endpoint.timeoutMs() > 0
                ? endpoint.timeoutMs() : config.endpointTimeoutMs();
        Duration timeout = Duration.ofMillis(timeoutMs);
        int attempts = 1 + config.retriesPerUpstream();
        IOException lastError = null;

        for (int i = 0; i < attempts; i++) {
            long startedNanos = System.nanoTime();
            String endpointKey = endpoint.address() + ":" + endpoint.port();
            if (metrics != null) {
                metrics.incrementCounter("dns.upstream.queries", endpointKey);
            }
            try {
                byte[] responseWire = candidate.transport().exchange(wire, timeout);
                long elapsedNanos = System.nanoTime() - startedNanos;
                long elapsed = TimeUnit.NANOSECONDS.toMillis(elapsedNanos);
                // RTT 样本只在网络请求成功返回时记录；失败交给 UpstreamHealth 熔断，
                // 不写入惩罚 RTT，避免 5000ms 假样本污染 EMA/σ/导数导致恢复期抖动。
                recordRtt(candidate, elapsedNanos);
                stats.lastLatencyMs.set(elapsed);
                if (metrics != null) {
                    metrics.recordLatency("dns.upstream.latency", elapsed, endpointKey);
                }
                DnsResponse response = parser.parse(
                        responseWire, request.id(), candidate.authority(), elapsed);
                if (isDeferrableRcode(response.rcode())) {
                    candidate.health().recordFailure();
                    recordAttemptFailure(metrics, endpointKey);
                    return DnsEndpointOutcome.failure(response, null);
                }
                candidate.health().recordSuccess();
                return DnsEndpointOutcome.success(response);
            } catch (SocketTimeoutException e) {
                candidate.health().recordFailure();
                recordAttemptFailure(metrics, endpointKey);
                lastError = e;
            } catch (IOException e) {
                candidate.health().recordFailure();
                recordAttemptFailure(metrics, endpointKey);
                lastError = e;
            } catch (RuntimeException e) {
                candidate.health().recordFailure();
                recordAttemptFailure(metrics, endpointKey);
                lastError = new IOException("上游处理异常: " + candidate.authority(), e);
                break;
            }
        }
        return DnsEndpointOutcome.failure(null, lastError);
    }

    /**
     * 失败尝试计数：{@code dns.upstream.queries} 在每次尝试前自增（含失败与重试），
     * 而 {@code dns.upstream.latency} 只在成功应答后记录。没有本计数时，
     * 一个持续超时的上游会表现为「有查询次数、响应时间为空」，无法从面板判断其实是在失败。
     */
    private static void recordAttemptFailure(MetricsRegistry metrics, String endpointKey) {
        if (metrics != null) {
            metrics.incrementCounter("dns.upstream.failures", endpointKey);
        }
    }

    /**
     * 把纳秒耗时换算为毫秒并回调动态调度器。
     *
     * <p>{@link com.example.dns.upstream.scheduler.NodeMetrics#recordSample(double)}
     * 要求样本为正的有限值；{@code System.nanoTime()} 在极快回环请求上可能给出 0 纳秒，
     * 因此下限钳到 1 微秒（0.001ms），避免把合法成功请求变成非法样本。</p>
     */
    private void recordRtt(UpstreamCandidate candidate, long elapsedNanos) {
        if (rttRecorder == null) {
            return;
        }
        double rttMillis = elapsedNanos / 1_000_000.0;
        if (!(rttMillis > 0.0) || !Double.isFinite(rttMillis)) {
            rttMillis = 0.001;
        }
        rttRecorder.record(candidate, rttMillis);
    }

    /**
     * 上游返回的可重试错误码：视为该上游不可用，切换下一候选；
     * NOERROR/NXDOMAIN 为最终结果直接透传。
     */
    private boolean isDeferrableRcode(DnsErrorCode rcode) {
        return switch (rcode) {
            case SERVFAIL, REFUSED, FORMERR, NOTIMP, UPSTREAM_FAILURE, UPSTREAM_TIMEOUT ->
                    true;
            default -> false;
        };
    }

    private record DnsEndpointOutcome(boolean success, DnsResponse response, IOException ioError) {

        static DnsEndpointOutcome success(DnsResponse response) {
            return new DnsEndpointOutcome(true, response, null);
        }

        /** 失败；response 为上游返回的可重试 rcode 应答（可为 null），ioError 为传输异常（可为 null）。 */
        static DnsEndpointOutcome failure(DnsResponse response, IOException ioError) {
            return new DnsEndpointOutcome(false, response, ioError);
        }
    }

    @Override
    public void close() {
        routingBuilder.shutdownNow();
        List<DomainRoutingRule> rules = routedRules;
        routedRules = List.of();
        closeRulesQuietly(rules);
        for (UpstreamCandidate candidate : candidates) {
            try {
                candidate.transport().close();
            } catch (RuntimeException ignored) {
                // 关闭失败不影响其余通道
            }
        }
        if (ownsExecutor) {
            executor.shutdown();
        }
    }
}
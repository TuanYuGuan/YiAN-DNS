package com.example.dns.upstream;

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.upstream.health.UpstreamHealth;
import com.example.dns.upstream.selector.FailoverSelector;
import com.example.dns.upstream.selector.PrioritySelector;
import com.example.dns.upstream.selector.RandomSelector;
import com.example.dns.upstream.selector.RoundRobinSelector;
import com.example.dns.upstream.selector.SequentialSelector;
import com.example.dns.upstream.selector.UpstreamSelector;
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
        this.config = Objects.requireNonNull(config, "config");
        this.metrics = metrics;
        this.executor = Objects.requireNonNull(executor, "executor");
        this.ownsExecutor = ownsExecutor;
        this.concurrency = new Semaphore(config.maxConcurrent());
        List<UpstreamCandidate> built = new ArrayList<>(config.endpoints().size());
        for (UpstreamEndpoint endpoint : config.endpoints()) {
            built.add(new UpstreamCandidate(
                    endpoint,
                    TransportFactory.create(endpoint),
                    new UpstreamHealth(config.failureThreshold(), config.cooldownMs())));
        }
        this.candidates = List.copyOf(built);
        this.selector = switch (config.strategy()) {
            case SEQUENTIAL -> new SequentialSelector(this.candidates);
            case ROUND_ROBIN -> new RoundRobinSelector(this.candidates);
            case RANDOM -> new RandomSelector(this.candidates);
            // PARALLEL 不依赖候选顺序，使用顺序选择器保持配置原序
            case PARALLEL -> new SequentialSelector(this.candidates);
            case PRIORITY -> new PrioritySelector(this.candidates);
            case FAILOVER -> new FailoverSelector(this.candidates);
        };
    }

    @Override
    public CompletionStage<DnsResponse> apply(DnsRequest request) {
        return resolve(request);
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
            long start = System.currentTimeMillis();
            String endpointKey = endpoint.address() + ":" + endpoint.port();
            if (metrics != null) {
                metrics.incrementCounter("dns.upstream.queries", endpointKey);
            }
            try {
                byte[] responseWire = candidate.transport().exchange(wire, timeout);
                long elapsed = System.currentTimeMillis() - start;
                stats.lastLatencyMs.set(elapsed);
                if (metrics != null) {
                    metrics.recordLatency("dns.upstream.latency", elapsed, endpointKey);
                }
                DnsResponse response = parser.parse(
                        responseWire, request.id(), candidate.authority(), elapsed);
                if (isDeferrableRcode(response.rcode())) {
                    candidate.health().recordFailure();
                    return DnsEndpointOutcome.failure(response, null);
                }
                candidate.health().recordSuccess();
                return DnsEndpointOutcome.success(response);
            } catch (SocketTimeoutException e) {
                candidate.health().recordFailure();
                lastError = e;
            } catch (IOException e) {
                candidate.health().recordFailure();
                lastError = e;
            } catch (RuntimeException e) {
                candidate.health().recordFailure();
                lastError = new IOException("上游处理异常: " + candidate.authority(), e);
                break;
            }
        }
        return DnsEndpointOutcome.failure(null, lastError);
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
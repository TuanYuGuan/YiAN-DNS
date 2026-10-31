package com.example.dns.filter;

import com.example.dns.api.DnsRequest;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 原子可替换过滤引擎门面：查询线程只做一次 volatile/AtomicReference 读取，
 * 热更新在旁路线程构建完整新引擎后一次性 swap，读写零锁。
 */
public final class ReloadableFilterEngine implements FilterEngine {

    private final AtomicReference<FilterEngine> delegate;

    public ReloadableFilterEngine(FilterEngine initial) {
        this.delegate = new AtomicReference<>(Objects.requireNonNull(initial, "initial"));
    }

    public void swap(FilterEngine next) {
        delegate.set(Objects.requireNonNull(next, "next"));
    }

    public FilterEngine current() {
        return delegate.get();
    }

    @Override
    public FilterDecision evaluate(String normalizedQname) {
        return delegate.get().evaluate(normalizedQname);
    }

    @Override
    public FilterResult evaluate(DnsRequest request) {
        return delegate.get().evaluate(request);
    }

    @Override
    public void reload() {
        delegate.get().reload();
    }
}
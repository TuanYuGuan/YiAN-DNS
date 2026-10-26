package com.example.dns.core.exchange;

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

import java.net.InetSocketAddress;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 一次 DNS 交换的贯穿对象：请求、客户端、响应与共享上下文。
 * 在接收线程创建，经由处理链各环节，最终携带响应返回网络层。
 */
public final class DnsExchange {

    private final DnsRequest request;
    private final InetSocketAddress client;
    private final Map<String, Object> context = new ConcurrentHashMap<>();
    private volatile DnsResponse response;
    private volatile boolean dropped;

    public DnsExchange(DnsRequest request, InetSocketAddress client) {
        this.request = Objects.requireNonNull(request, "request");
        this.client = Objects.requireNonNull(client, "client");
    }

    public DnsRequest request() {
        return request;
    }

    public InetSocketAddress client() {
        return client;
    }

    public DnsResponse response() {
        return response;
    }

    public boolean isDropped() {
        return dropped;
    }

    public boolean hasResponse() {
        return response != null;
    }

    public void setResponse(DnsResponse response) {
        this.response = response;
        this.dropped = false;
    }

    public void drop() {
        this.dropped = true;
        this.response = null;
    }

    public Map<String, Object> context() {
        return context;
    }

    public Object attribute(String key) {
        return context.get(key);
    }

    public void attribute(String key, Object value) {
        context.put(key, value);
    }
}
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

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.cache.SimpleTtlCache;
import com.example.dns.config.ConfigValidationException;
import com.example.dns.config.DnsConfigManager;
import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.logging.QueryLogConfig;
import com.example.dns.logging.QueryLogService;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.web.WebAdminServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;

/**
 * 最小可运行示例：UDP + TCP 监听，演示响应构造与完整链路。
 * 运行：java -cp <classpath> com.example.dns.proxy.DnsServerExample [udpPort]
 * 规则：refused.* → REFUSED；nx.* → NXDOMAIN；
 *       cname.demo → CNAME；aaa.* → AAAA；其余 → NOERROR + A 1.2.3.4。
 * 同时在管理端口（默认 8080，与 DNS 监听端口分离）启动 Web 管理 REST API。
 */
public final class DnsServerExample {

    private DnsServerExample() {
    }

    public static void main(String[] args) throws IOException, ConfigValidationException {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 5353;

        MetricsRegistry metrics = new InMemoryMetricsRegistry();
        DnsjavaCodec codec = new DnsjavaCodec();
        // v1.1.0-Beta3：唯一工厂签名 create(config, store)；示例进程内无持久化，store 传 null
        QueryLogService queryLog = QueryLogService.create(QueryLogConfig.defaults(), null);
        DnsConfigManager configManager = DnsConfigManager.fromFiles();
        configManager.persistTo(Path.of("config.yaml"));
        configManager.load();
        SimpleTtlCache cache = new SimpleTtlCache(10_000, 60);
        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                null,
                cache,
                DnsServerExample::resolve,
                List.of(),
                List.of(),
                queryLog,
                metrics);

        DnsServerHandler handler = new DnsServerHandler(codec, pipeline);
        InetSocketAddress bind = new InetSocketAddress("127.0.0.1", port);
        UdpDnsProxyServer udp = new UdpDnsProxyServer(bind, handler);
        TcpDnsProxyServer tcp = new TcpDnsProxyServer(bind, handler);
        udp.start();
        tcp.start();
        System.out.println("DNS server started on " + udp.localAddress().getPort()
                + " (udp+tcp), e.g. dig @127.0.0.1 -p " + udp.localAddress().getPort() + " example.com");

        WebAdminServer webAdmin = WebAdminServer.builder(new InetSocketAddress("127.0.0.1", 8080))
                .configManager(configManager)
                .metrics(metrics)
                .queryLog(queryLog)
                .cache(cache)
                .build();
        webAdmin.start();
        System.out.println("Web admin started on 127.0.0.1:" + webAdmin.port()
                + " (management plane, separate from DNS port " + udp.localAddress().getPort() + ")");
    }

    private static CompletionStage<DnsResponse> resolve(DnsRequest request) {
        String qname = request.normalizedQname().toLowerCase(Locale.ROOT);
        String id = request.id();
        if (qname.startsWith("refused.")) {
            return CompletableFuture.completedFuture(ResponseFactory.refused(id));
        }
        if (qname.startsWith("nx.")) {
            return CompletableFuture.completedFuture(ResponseFactory.nxdomain(id));
        }
        if (qname.equals("cname.demo")) {
            return CompletableFuture.completedFuture(ResponseFactory.noerror(id,
                    ResponseFactory.cname(qname, 300, "target.example.com"),
                    ResponseFactory.a("target.example.com", 300, "1.2.3.4")));
        }
        if (qname.startsWith("aaa.")) {
            return CompletableFuture.completedFuture(ResponseFactory.noerror(id,
                    ResponseFactory.aaaa(qname, 300, "2001:db8::1")));
        }
        return CompletableFuture.completedFuture(ResponseFactory.noerror(id,
                ResponseFactory.a(qname, 300, "1.2.3.4")));
    }
}
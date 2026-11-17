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

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;

import java.util.concurrent.TimeUnit;

/**
 * 最小可运行示例：配置 UDP + TCP 双上游（轮询 + 故障切换），
 * 发起两次演示查询并打印结果与统计。
 * 运行：java -cp <classpath> com.example.dns.upstream.UpstreamExample [上游1] [上游2]
 * 参数形如 udp://8.8.8.8:53（默认 udp://8.8.8.8:53 与 udp://1.1.1.1:53）。
 */
public final class UpstreamExample {

    private UpstreamExample() {
    }

    public static void main(String[] args) throws Exception {
        UpstreamEndpoint first = parse(args.length > 0 ? args[0] : "udp://8.8.8.8:53");
        UpstreamEndpoint second = parse(args.length > 1 ? args[1] : "udp://1.1.1.1:53");

        UpstreamConfig config = UpstreamConfig.builder()
                .endpoint(first)
                .endpoint(second)
                .strategy(LoadBalanceStrategy.ROUND_ROBIN)
                .endpointTimeout(2_000)
                .totalTimeout(6_000)
                .maxUpstreamAttempts(2)
                .failureThreshold(3)
                .cooldown(10_000)
                .build();

        ConfigUpstreamProvider provider = new ConfigUpstreamProvider(config);
        System.out.println("上游列表: " + provider.upstreams());

        try (UpstreamForwarder forwarder = new UpstreamForwarder(config)) {
            for (String qname : new String[]{"example.com", "github.com"}) {
                DnsRequest request = new DnsRequest(
                        "demo-" + qname, "127.0.0.1", qname, RecordType.A,
                        true, System.currentTimeMillis(), buildQuery(qname));
                DnsResponse response = forwarder.resolve(request)
                        .toCompletableFuture().get(10, TimeUnit.SECONDS);
                System.out.println(qname + " → " + response.rcode()
                        + " answers=" + response.answers().size()
                        + " upstream=" + response.upstreamAddress()
                        + " elapsed=" + response.elapsedMs() + "ms");
                response.answers().forEach(r ->
                        System.out.println("  " + r.type() + " " + r.name() + " → " + r.value()));
            }
            System.out.println("统计: " + forwarder.stats());
        }
    }

    private static UpstreamEndpoint parse(String spec) {
        int sep = spec.indexOf("://");
        String scheme = sep > 0 ? spec.substring(0, sep).toUpperCase() : "UDP";
        String rest = sep > 0 ? spec.substring(sep + 3) : spec;
        int colon = rest.lastIndexOf(':');
        String host = rest.substring(0, colon);
        int port = Integer.parseInt(rest.substring(colon + 1));
        UpstreamProtocol protocol = UpstreamProtocol.valueOf(scheme);
        return new UpstreamEndpoint(host, port, protocol, 0, 0, null, null);
    }

    private static byte[] buildQuery(String qname) {
        org.xbill.DNS.Message message = new org.xbill.DNS.Message();
        message.getHeader().setFlag(org.xbill.DNS.Flags.RD);
        message.addRecord(new QuestionRecord(
                        org.xbill.DNS.Name.fromConstantString(qname + "."),
                        org.xbill.DNS.Type.A, org.xbill.DNS.DClass.IN),
                org.xbill.DNS.Section.QUESTION);
        return message.toWire();
    }

    /** dnsjava 3.6 无公开 newQuery 工厂，用空 rdata Record 子类承载 Question 段。 */
    private static final class QuestionRecord extends org.xbill.DNS.Record {

        QuestionRecord(org.xbill.DNS.Name name, int type, int dclass) {
            super(name, type, dclass, 0);
        }

        @Override
        protected void rrFromWire(org.xbill.DNS.DNSInput in) {
        }

        @Override
        protected String rrToString() {
            return "";
        }

        @Override
        protected void rdataFromString(org.xbill.DNS.Tokenizer t, org.xbill.DNS.Name origin) {
        }

        @Override
        protected void rrToWire(org.xbill.DNS.DNSOutput out, org.xbill.DNS.Compression c,
                                boolean canonical) {
        }
    }
}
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

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.ResolvedRecord;
import com.example.dns.cache.SimpleTtlCache;
import com.example.dns.core.codec.DnsjavaCodec;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.filter.FilterDecision;
import com.example.dns.filter.FilterEngine;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.plugin.DnsRequestFilter;
import com.example.dns.plugin.DnsResponseFilter;
import com.example.dns.plugin.RequestFilterDecision;
import com.example.dns.plugin.ResponseFilterDecision;
import com.example.dns.proxy.DnsHandlerPipeline;
import com.example.dns.proxy.DnsServerHandler;
import com.example.dns.proxy.TcpDnsProxyServer;
import com.example.dns.proxy.UdpDnsProxyServer;
import org.xbill.DNS.DClass;

import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;
import java.util.Locale;

public final class DnsCoreSmoke {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) throws Exception {
        DnsjavaCodec codec = new DnsjavaCodec();
        InMemoryMetricsRegistry metrics = new InMemoryMetricsRegistry();

        DnsRequestFilter dropFilter = new DnsRequestFilter() {
            public String getName() { return "drop-test"; }
            public String getVersion() { return "1.0"; }
            public String getDescription() { return "drop drop.test"; }
            public RequestFilterDecision filter(DnsRequest r) {
                if (r.normalizedQname().equals("drop.test")) {
                    return new RequestFilterDecision.Drop();
                }
                return new RequestFilterDecision.Continue(r);
            }
        };
        DnsResponseFilter rewriteFilter = new DnsResponseFilter() {
            public String getName() { return "rewrite-test"; }
            public String getVersion() { return "1.0"; }
            public String getDescription() { return "rewrite A to 5.6.7.8"; }
            public ResponseFilterDecision filter(DnsRequest req, DnsResponse resp) {
                if (resp.rcode() == com.example.dns.api.DnsErrorCode.NOERROR) {
                    List<ResolvedRecord> rewritten = resp.answers().stream()
                            .map(rec -> rec.type() == com.example.dns.api.RecordType.A
                                    ? new ResolvedRecord(rec.name(), rec.type(), rec.ttl(), "5.6.7.8")
                                    : rec)
                            .toList();
                    return new ResponseFilterDecision.Continue(new DnsResponse(
                            resp.requestId(), resp.rcode(), rewritten,
                            resp.fromCache(), resp.upstreamAddress(), resp.elapsedMs()));
                }
                return new ResponseFilterDecision.Continue(resp);
            }
        };

        FilterEngine noBlock = new FilterEngine() {
            public FilterDecision evaluate(String q) { return FilterDecision.DEFAULT; }
            public void reload() { }
        };

        DnsHandlerPipeline pipeline = new DnsHandlerPipeline(
                noBlock,
                new SimpleTtlCache(1000, 60),
                DnsCoreSmoke::resolve,
                List.of(dropFilter),
                List.of(rewriteFilter),
                null,
                metrics);
        DnsServerHandler handler = new DnsServerHandler(codec, pipeline);

        UdpDnsProxyServer udp = new UdpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler);
        TcpDnsProxyServer tcp = new TcpDnsProxyServer(
                new InetSocketAddress("127.0.0.1", 0), handler);
        udp.start();
        tcp.start();
        int port = udp.localAddress().getPort();
        int tcpPort = tcp.localAddress().getPort();
        Thread.sleep(100);

        try {
            Message r1 = udpQuery(port, "example.com.", Type.A);
            check("UDP NOERROR", r1.getHeader().getRcode() == 0);
            check("UDP A 5.6.7.8 (响应链改写)", hasAddress(r1, "5.6.7.8"));

            Message r2 = udpQuery(port, "nx.test.", Type.A);
            check("UDP NXDOMAIN", r2.getHeader().getRcode() == 3);

            Message r3 = udpQuery(port, "refused.test.", Type.A);
            check("UDP REFUSED", r3.getHeader().getRcode() == 5);

            Message r4 = udpQuery(port, "cname.demo.", Type.A);
            check("UDP CNAME", r4.getSection(1).stream()
                    .anyMatch(rec -> rec.getType() == Type.CNAME));

            Message r5 = udpQuery(port, "aaa.test.", Type.AAAA);
            check("UDP AAAA", hasAddress(r5, "2001:db8::1"));

            boolean dropped = false;
            try {
                udpQueryShortTimeout(port, "drop.test.", Type.A, 1200);
            } catch (java.net.SocketTimeoutException e) {
                dropped = true;
            }
            check("请求链 Drop 无响应", dropped);

            Message r7 = tcpQuery(tcpPort, "example.com.", Type.A);
            check("TCP NOERROR + A 5.6.7.8", r7.getHeader().getRcode() == 0
                    && hasAddress(r7, "5.6.7.8"));

            Message r8 = udpQuery(port, "example.com.", Type.A);
            check("缓存命中", r8.getHeader().getRcode() == 0
                    && metrics.getCounterValue("dns.query.cache.hit") >= 1
                    && hasAddress(r8, "5.6.7.8"));
        } finally {
            udp.stop();
            tcp.stop();
        }

        System.out.println("PASSED=" + passed + " FAILED=" + failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    private static java.util.concurrent.CompletionStage<DnsResponse> resolve(DnsRequest request) {
        String q = request.normalizedQname().toLowerCase(Locale.ROOT);
        if (q.startsWith("refused.")) {
            return java.util.concurrent.CompletableFuture.completedFuture(
                    ResponseFactory.refused(request.id()));
        }
        if (q.startsWith("nx.")) {
            return java.util.concurrent.CompletableFuture.completedFuture(
                    ResponseFactory.nxdomain(request.id()));
        }
        if (q.equals("cname.demo")) {
            return java.util.concurrent.CompletableFuture.completedFuture(
                    ResponseFactory.noerror(request.id(),
                            ResponseFactory.cname(q, 300, "target.example.com"),
                            ResponseFactory.a("target.example.com", 300, "1.2.3.4")));
        }
        if (q.startsWith("aaa.")) {
            return java.util.concurrent.CompletableFuture.completedFuture(
                    ResponseFactory.noerror(request.id(), ResponseFactory.aaaa(q, 300, "2001:db8::1")));
        }
        return java.util.concurrent.CompletableFuture.completedFuture(
                ResponseFactory.noerror(request.id(), ResponseFactory.a(q, 300, "1.2.3.4")));
    }

    private static Message udpQuery(int port, String qname, int type) throws Exception {
        return udpQueryShortTimeout(port, qname, type, 4000);
    }

    private static Message udpQueryShortTimeout(int port, String qname, int type, int timeoutMs)
            throws Exception {
        Record question = Record.newRecord(Name.fromConstantString(qname), type, DClass.IN);
        byte[] wire = Message.newQuery(question).toWire();
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(timeoutMs);
            socket.send(new DatagramPacket(wire, wire.length,
                    new InetSocketAddress("127.0.0.1", port)));
            byte[] buf = new byte[4096];
            DatagramPacket packet = new DatagramPacket(buf, buf.length);
            socket.receive(packet);
            byte[] exact = java.util.Arrays.copyOfRange(
                    packet.getData(), packet.getOffset(), packet.getOffset() + packet.getLength());
            return new Message(exact);
        }
    }

    private static Message tcpQuery(int port, String qname, int type) throws Exception {
        Record question = Record.newRecord(Name.fromConstantString(qname), type, DClass.IN);
        byte[] wire = Message.newQuery(question).toWire();
        try (Socket socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(4000);
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            out.writeShort(wire.length);
            out.write(wire);
            out.flush();
            DataInputStream in = new DataInputStream(socket.getInputStream());
            int length = in.readUnsignedShort();
            byte[] body = new byte[length];
            in.readFully(body);
            return new Message(body);
        }
    }

    private static boolean hasAddress(Message message, String address) {
        java.net.InetAddress expected;
        try {
            expected = java.net.InetAddress.getByName(address);
        } catch (java.net.UnknownHostException e) {
            return false;
        }
        return message.getSection(1).stream().anyMatch(rec -> {
            if (rec instanceof org.xbill.DNS.ARecord a) {
                return a.getAddress().equals(expected);
            }
            if (rec instanceof org.xbill.DNS.AAAARecord aaaa) {
                return aaaa.getAddress().equals(expected);
            }
            return false;
        });
    }

    private static void check(String name, boolean ok) {
        if (ok) {
            passed++;
            System.out.println("[PASS] " + name);
        } else {
            failed++;
            System.out.println("[FAIL] " + name);
        }
    }
}
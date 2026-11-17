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

package com.example.dns.upstream.transport;

import com.example.dns.upstream.UpstreamEndpoint;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * DoH 上游（RFC 8484）：JDK HttpClient POST，body 为原始 DNS wire 报文，
 * Content-Type: application/dns-message。HttpClient 全实例共享以复用连接池。
 */
public final class DohUpstreamTransport implements UpstreamTransport {

    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    private final URI uri;
    private final String authority;

    public DohUpstreamTransport(UpstreamEndpoint endpoint) {
        String host = endpoint.address().contains(":")
                && !endpoint.address().startsWith("[")
                ? "[" + endpoint.address() + "]"
                : endpoint.address();
        String path = endpoint.dohPath().startsWith("/")
                ? endpoint.dohPath() : "/" + endpoint.dohPath();
        this.uri = URI.create("https://" + host + ":" + endpoint.port() + path);
        this.authority = endpoint.address() + ":" + endpoint.port() + path;
    }

    @Override
    public String authority() {
        return authority;
    }

    @Override
    public byte[] exchange(byte[] query, Duration timeout) throws IOException {
        HttpRequest request = HttpRequest.newBuilder(uri)
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .timeout(timeout)
                .POST(HttpRequest.BodyPublishers.ofByteArray(query))
                .build();
        try {
            HttpResponse<byte[]> response = CLIENT.send(request, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                throw new IOException("DoH HTTP 状态异常: " + response.statusCode() + " from " + authority);
            }
            byte[] body = response.body();
            if (body == null || body.length < 12) {
                throw new IOException("DoH 响应体无效 from " + authority);
            }
            return body;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("DoH 请求被中断: " + authority, e);
        }
    }

    @Override
    public void close() {
    }
}
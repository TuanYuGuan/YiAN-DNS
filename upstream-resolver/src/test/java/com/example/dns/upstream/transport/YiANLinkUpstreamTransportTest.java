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

import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * YiAN-Link 上游传输（客户端侧）端到端回归：用循环回环上的「假 YiAN-Link 服务端」
 * （真 Socket + {@link YiANLinkCrypto} 组帧）验证与 {@code YiANLinkServer} 镜像的
 * 帧序、防重放、失败语义与 deadline 行为。手法对齐 dns-proxy 的
 * {@code YiANLinkServerTest}（同步 Socket，不起真实网关）。
 */
class YiANLinkUpstreamTransportTest {

    /** 与服务端测试同款 32 字节 Base64 PSK。 */
    private static final String PSK_B64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    private static final byte[] PSK = Base64.getDecoder().decode(PSK_B64);
    private static final byte[] PSK_ALT = Base64.getDecoder()
            .decode("ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTAw");

    // ---------- 正常路径 ----------

    @Test
    void 正常请求应答往返并保持StreamId() throws Exception {
        byte[] query = new byte[]{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 't', 'e', 's', 't'};
        try (FakeServer server = new FakeServer(PSK, frame -> {
            YiANLinkCrypto.DecryptedFrame req = YiANLinkCrypto.decryptFrame(frame, PSK);
            // 服务端契约：应答 payload 原样回传并复用请求 StreamId
            return YiANLinkCrypto.encrypt(req.payload(), req.streamId(), PSK);
        })) {
            byte[] answer = transport(server).exchange(query, Duration.ofSeconds(3));
            assertArrayEquals(query, answer, "应答必须解密还原为服务端回传的 DNS wire");
            assertTrue(transport(server).authority().contains(String.valueOf(server.port())),
                    "authority 必须携带端口供日志/指标聚合");
        }
    }

    // ---------- 失败语义（全部必须落到 IOException，保证熔断计入失败） ----------

    @Test
    void 密钥不符的应答转抛IOException() throws Exception {
        try (FakeServer server = new FakeServer(PSK, frame -> {
            YiANLinkCrypto.DecryptedFrame req = YiANLinkCrypto.decryptFrame(frame, PSK);
            // 对端以另一把密钥加密应答：客户端 GCM Tag 校验必然失败
            return YiANLinkCrypto.encrypt(req.payload(), req.streamId(), PSK_ALT);
        })) {
            assertThrows(IOException.class,
                    () -> transport(server).exchange("q".getBytes(), Duration.ofSeconds(2)));
        }
    }

    @Test
    void 应答时间戳超防重放窗口被拒绝() throws Exception {
        try (FakeServer server = new FakeServer(PSK, frame -> {
            YiANLinkCrypto.DecryptedFrame req = YiANLinkCrypto.decryptFrame(frame, PSK);
            long staleEpoch = System.currentTimeMillis() / 1000L - 120L; // > 60s 偏差
            return frameWithTimestamp(req.payload(), req.streamId(), staleEpoch, PSK);
        })) {
            assertThrows(IOException.class,
                    () -> transport(server).exchange("q".getBytes(), Duration.ofSeconds(2)));
        }
    }

    @Test
    void 应答StreamId不符被拒绝() throws Exception {
        try (FakeServer server = new FakeServer(PSK, frame -> {
            YiANLinkCrypto.DecryptedFrame req = YiANLinkCrypto.decryptFrame(frame, PSK);
            return YiANLinkCrypto.encrypt(req.payload(), req.streamId() ^ 0x5A5A5A5A, PSK);
        })) {
            IOException e = assertThrows(IOException.class,
                    () -> transport(server).exchange("q".getBytes(), Duration.ofSeconds(2)));
            assertTrue(e.getMessage() != null && e.getMessage().contains("StreamId"),
                    "必须给出 StreamId 不符的明确原因: " + e.getMessage());
        }
    }

    @Test
    void 非法帧长直接判定协议错误() throws Exception {
        byte[] tinyBodyLength = new byte[]{0, 0, 0, 2}; // < IV+Tag 下限
        byte[] bogusRest = new byte[]{1, 2};
        try (FakeServer server = new FakeServer(PSK, frame -> {
            byte[] reply = new byte[tinyBodyLength.length + bogusRest.length];
            System.arraycopy(tinyBodyLength, 0, reply, 0, 4);
            System.arraycopy(bogusRest, 0, reply, 4, 2);
            return reply;
        })) {
            assertThrows(IOException.class,
                    () -> transport(server).exchange("q".getBytes(), Duration.ofSeconds(2)));
        }
    }

    @Test
    void 半帧断连按超时语义抛出供熔断计入() throws Exception {
        // 只写 2 字节帧头即关闭：read 返回 -1 → 必须 SocketTimeoutException（协议约束）
        try (FakeServer server = new FakeServer(PSK, frame -> new byte[]{0, 0})) {
            assertThrows(SocketTimeoutException.class,
                    () -> transport(server).exchange("q".getBytes(), Duration.ofSeconds(2)));
        }
    }

    @Test
    void 静默服务端在deadline处抛超时() throws Exception {
        try (FakeServer server = new FakeServer(PSK, frame -> {
            try {
                Thread.sleep(2_000L); // 超过客户端 deadline
            } catch (InterruptedException ignore) {
                Thread.currentThread().interrupt();
            }
            return null;
        })) {
            assertThrows(SocketTimeoutException.class,
                    () -> transport(server).exchange("q".getBytes(), Duration.ofMillis(300)));
        }
    }

    // ---------- 构造校验（配置错误早暴露，PSK 不进消息） ----------

    @Test
    void psk缺失或非Base64或长度不符构造即报错() {
        InetSocketAddress addr = new InetSocketAddress("127.0.0.1", 1);
        assertThrows(IllegalArgumentException.class,
                () -> new YiANLinkUpstreamTransport(addr, null));
        assertThrows(IllegalArgumentException.class,
                () -> new YiANLinkUpstreamTransport(addr, "   "));
        assertThrows(IllegalArgumentException.class,
                () -> new YiANLinkUpstreamTransport(addr, "!!_not_base64!!"));
        assertThrows(IllegalArgumentException.class,
                () -> new YiANLinkUpstreamTransport(addr, Base64.getEncoder()
                        .encodeToString(new byte[16]))); // 128 位非法
    }

    @Test
    void 非法PSK的异常消息不回显密钥() {
        InetSocketAddress addr = new InetSocketAddress("127.0.0.1", 1);
        String secretish = Base64.getEncoder().encodeToString(new byte[16]);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> new YiANLinkUpstreamTransport(addr, secretish));
        assertTrue(!String.valueOf(e.getMessage()).contains(secretish),
                "异常消息不得携带 PSK 明文: " + e.getMessage());
    }

    /** 假服务端应答策略：允许抛出 checked 异常（原生 Cipher 组帧路径），异常=不回包断连。 */
    private interface FrameResponder {
        byte[] respond(byte[] requestFrame) throws Exception;
    }

    // ---------- 工具 ----------

    private static YiANLinkUpstreamTransport transport(FakeServer server) {
        return new YiANLinkUpstreamTransport(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), server.port()), PSK_B64);
    }

    /** 手工组帧（指定时间戳）：复用与服务端测试 frameWithTimestamp 相同的原生 Cipher 路径。 */
    private static byte[] frameWithTimestamp(byte[] payload, int streamId, long epochSeconds,
                                             byte[] psk) throws Exception {
        byte[] plain = new byte[8 + payload.length];
        writeIntBE(plain, 0, (int) epochSeconds);
        writeIntBE(plain, 4, streamId);
        System.arraycopy(payload, 0, plain, 8, payload.length);
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(psk, "AES"),
                new GCMParameterSpec(128, iv));
        byte[] ciphertext = cipher.doFinal(plain);
        byte[] frame = new byte[4 + iv.length + ciphertext.length];
        writeIntBE(frame, 0, iv.length + ciphertext.length);
        System.arraycopy(iv, 0, frame, 4, iv.length);
        System.arraycopy(ciphertext, 0, frame, 4 + iv.length, ciphertext.length);
        return frame;
    }

    private static void writeIntBE(byte[] out, int offset, int value) {
        out[offset] = (byte) (value >>> 24);
        out[offset + 1] = (byte) (value >>> 16);
        out[offset + 2] = (byte) (value >>> 8);
        out[offset + 3] = (byte) value;
    }

    /**
     * 循环回环上的假 YiAN-Link 上游：接受一条连接，读取完整请求帧，
     * 交给 rawResponder 得到要回写的原始字节（null/异常 = 不回包直接断开）。
     */
    private static final class FakeServer implements AutoCloseable {

        private final ServerSocket socket;

        FakeServer(byte[] serverPsk, FrameResponder rawResponder) throws IOException {
            socket = new ServerSocket(0, 4, InetAddress.getLoopbackAddress());
            socket.setSoTimeout(10_000);
            Thread.ofVirtual().name("fake-yianlink-upstream").start(() -> {
                try (Socket client = socket.accept()) {
                    byte[] frame = readFrame(client.getInputStream());
                    byte[] reply = frame == null ? null : rawResponder.respond(frame);
                    if (reply != null) {
                        client.getOutputStream().write(reply);
                        client.getOutputStream().flush();
                    }
                } catch (Exception ignore) {
                    // 测试替身：任何对端/策略异常都以断连表达
                }
            });
        }

        int port() {
            return socket.getLocalPort();
        }

        private static byte[] readFrame(InputStream in) throws IOException {
            byte[] header = readExactly(in, 4);
            if (header == null) {
                return null;
            }
            int body = ((header[0] & 0xFF) << 24) | ((header[1] & 0xFF) << 16)
                    | ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
            if (body < 0 || body > YiANLinkCrypto.MAX_FRAME_BODY_BYTES) {
                return null;
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream(4 + body);
            out.write(header, 0, 4);
            byte[] rest = readExactly(in, body);
            if (rest == null) {
                return null;
            }
            out.write(rest, 0, rest.length);
            return out.toByteArray();
        }

        private static byte[] readExactly(InputStream in, int length) throws IOException {
            byte[] buffer = new byte[length];
            int done = 0;
            while (done < length) {
                int n = in.read(buffer, done, length - done);
                if (n < 0) {
                    return null;
                }
                done += n;
            }
            return buffer;
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }
}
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

package com.example.dns.proxy.yianlink;

import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.upstream.transport.YiANLinkCrypto;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class YiANLinkServerTest {

    private static final byte[] PSK = Base64.getDecoder()
            .decode("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=");

    @Test
    void echoesPayloadWithSameStreamId() throws Exception {
        try (YiANLinkServer server = startServer((payload, clientIp) -> invert(payload))) {
            try (Socket socket = connect(server)) {
                socket.getOutputStream().write(YiANLinkCrypto.encrypt("dns-query".getBytes(), 77, PSK));
                socket.getOutputStream().flush();
                byte[] reply = readFrame(socket.getInputStream());
                assertNotNull(reply, "应收到加密回包");
                YiANLinkCrypto.DecryptedFrame frame = YiANLinkCrypto.decryptFrame(reply, PSK);
                assertNotNull(frame);
                assertEquals(77, frame.streamId(), "回包必须复用请求 StreamId");
                assertArrayEquals(invert("dns-query".getBytes()), frame.payload());
            }
        }
    }

    @Test
    void handlerReceivesRealClientAddress() throws Exception {
        AtomicReference<InetSocketAddress> captured = new AtomicReference<>();
        try (YiANLinkServer server = startServer((payload, clientIp) -> {
            captured.set(clientIp);
            return payload;
        })) {
            try (Socket socket = connect(server)) {
                socket.getOutputStream().write(YiANLinkCrypto.encrypt("addr".getBytes(), 5, PSK));
                socket.getOutputStream().flush();
                assertNotNull(readFrame(socket.getInputStream()));
                InetSocketAddress seen = captured.get();
                assertNotNull(seen, "handler 必须收到客户端地址");
                assertEquals(socket.getLocalAddress(), seen.getAddress(), "必须是对端真实 IP");
                assertEquals(socket.getLocalPort(), seen.getPort(), "必须是真实源端口");
                assertTrue(seen.getPort() > 0, "端口不能是占位符 0");
            }
        }
    }

    @Test
    void staleTimestampFrameIsDroppedAndConnectionSurvives() throws Exception {
        try (YiANLinkServer server = startServer((payload, clientIp) -> "ok".getBytes())) {
            try (Socket socket = connect(server)) {
                long stale = System.currentTimeMillis() / 1000L - 3600;
                socket.getOutputStream().write(frameWithTimestamp("stale".getBytes(), 9, stale));
                socket.getOutputStream().write(YiANLinkCrypto.encrypt("live".getBytes(), 10, PSK));
                socket.getOutputStream().flush();
                byte[] reply = readFrame(socket.getInputStream());
                assertNotNull(reply, "过期帧应被静默丢弃，后续正常帧仍应回包");
                YiANLinkCrypto.DecryptedFrame frame = YiANLinkCrypto.decryptFrame(reply, PSK);
                assertNotNull(frame);
                assertEquals(10, frame.streamId());
            }
        }
    }

    @Test
    void tamperedFrameClosesConnection() throws Exception {
        try (YiANLinkServer server = startServer((payload, clientIp) -> "ok".getBytes())) {
            try (Socket socket = connect(server)) {
                byte[] frame = YiANLinkCrypto.encrypt("dns".getBytes(), 1, PSK);
                frame[frame.length - 1] ^= 0x01;
                socket.getOutputStream().write(frame);
                socket.getOutputStream().flush();
                assertNull(readFrame(socket.getInputStream()), "篡改帧应立即断开连接");
            }
        }
    }

    @Test
    void illegalLengthClosesConnection() throws Exception {
        try (YiANLinkServer server = startServer((payload, clientIp) -> "ok".getBytes())) {
            try (Socket socket = connect(server)) {
                int bad = YiANLinkCrypto.MAX_FRAME_BODY_BYTES + 1;
                byte[] header = {(byte) (bad >>> 24), (byte) (bad >>> 16), (byte) (bad >>> 8), (byte) bad};
                socket.getOutputStream().write(header);
                socket.getOutputStream().flush();
                assertNull(readFrame(socket.getInputStream()), "非法帧长应立即断开连接");
            }
        }
    }

    @Test
    void nullBusinessResultKeepsConnectionOpen() throws Exception {
        try (YiANLinkServer server = startServer((payload, clientIp) -> null)) {
            try (Socket socket = connect(server)) {
                socket.setSoTimeout(600);
                socket.getOutputStream().write(YiANLinkCrypto.encrypt("drop".getBytes(), 3, PSK));
                socket.getOutputStream().flush();
                try {
                    assertNull(readFrame(socket.getInputStream()), "业务丢弃时不回包");
                } catch (java.net.SocketTimeoutException expected) {
                    // 读超时即证明未回包
                }
                socket.setSoTimeout(3000);
                socket.getOutputStream().write(YiANLinkCrypto.encrypt("next".getBytes(), 4, PSK));
                socket.getOutputStream().flush();
                assertFalse(socket.isClosed(), "业务丢弃不应关闭连接");
            }
        }
    }

    @Test
    void closeReleasesListenPort() throws Exception {
        YiANLinkServer server = startServer((payload, clientIp) -> payload);
        InetSocketAddress address = server.localAddress();
        assertNotNull(address);
        server.close();
        assertNull(server.localAddress());
        assertFalse(server.isRunning());
        try (ServerSocket rebind = new ServerSocket()) {
            rebind.setReuseAddress(true);
            bindEventually(rebind, address);
            assertEquals(address.getPort(), rebind.getLocalPort(), "关闭后端口必须可立即复用");
        }
    }

    /** Windows 上端口可能短暂处于 TIME_WAIT，绑定重试直到成功或超时，避免用例受平台时序影响。 */
    private static void bindEventually(ServerSocket socket, InetSocketAddress address) throws Exception {
        long deadline = System.nanoTime() + 3_000_000_000L;
        while (true) {
            try {
                socket.bind(address);
                return;
            } catch (java.net.BindException e) {
                if (System.nanoTime() >= deadline) {
                    throw e;
                }
                Thread.sleep(50);
            }
        }
    }

    @Test
    void connectionTrackerCountsRealTcpConnections() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        YiANLinkServer server = new YiANLinkServer(
                new InetSocketAddress("127.0.0.1", 0), PSK, (payload, clientIp) -> payload, tracker);
        server.start();
        try {
            try (Socket socket = connect(server)) {
                socket.getOutputStream().write(YiANLinkCrypto.encrypt("ping".getBytes(), 21, PSK));
                socket.getOutputStream().flush();
                assertNotNull(readFrame(socket.getInputStream()));
                assertEquals(1L, tracker.activeCount(YiANLinkServer.PROTOCOL),
                        "连接建立后活跃计数应为 1");
                assertEquals(1L, tracker.totalActive());
                assertEquals(1L, tracker.snapshot().get(YiANLinkServer.PROTOCOL),
                        "快照必须包含 YIANLINK 键");
            }
            awaitCount(tracker, 0L, "客户端断开后计数应归零");
            try (Socket first = connect(server); Socket second = connect(server)) {
                first.getOutputStream().write(YiANLinkCrypto.encrypt("a".getBytes(), 22, PSK));
                first.getOutputStream().flush();
                second.getOutputStream().write(YiANLinkCrypto.encrypt("b".getBytes(), 23, PSK));
                second.getOutputStream().flush();
                assertNotNull(readFrame(first.getInputStream()));
                assertNotNull(readFrame(second.getInputStream()));
                assertEquals(2L, tracker.activeCount(YiANLinkServer.PROTOCOL),
                        "两条并发连接计数应为 2");
                assertEquals(2L, tracker.totalActive(), "totalActive 应与 YiANLink 计数一致");
            }
            awaitCount(tracker, 0L, "全部断开后计数应归零");
        } finally {
            server.close();
        }
        assertEquals(0L, tracker.activeCount(YiANLinkServer.PROTOCOL), "服务关闭后计数必须归零");
    }

    /** 连接线程的 finally 是异步执行的，轮询等待计数到达目标值。 */
    private static void awaitCount(ConnectionsTracker tracker, long expected, String message)
            throws InterruptedException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (tracker.activeCount(YiANLinkServer.PROTOCOL) != expected && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        assertEquals(expected, tracker.activeCount(YiANLinkServer.PROTOCOL), message);
    }

    private static YiANLinkServer startServer(YiANLinkHandler handler) throws IOException {
        YiANLinkServer server = new YiANLinkServer(new InetSocketAddress("127.0.0.1", 0), PSK, handler);
        server.start();
        return server;
    }

    private static Socket connect(YiANLinkServer server) throws IOException {
        Socket socket = new Socket();
        socket.connect(server.localAddress(), 2000);
        socket.setSoTimeout(3000);
        return socket;
    }

    private static byte[] invert(byte[] data) {
        byte[] out = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            out[i] = (byte) (data[i] ^ 0x5A);
        }
        return out;
    }

    /** 手工构造指定时间戳的合法帧，用于验证防重放窗口。 */
    private static byte[] frameWithTimestamp(byte[] payload, int streamId, long timestampSeconds) throws Exception {
        byte[] plaintext = new byte[8 + payload.length];
        writeInt(plaintext, 0, (int) timestampSeconds);
        writeInt(plaintext, 4, streamId);
        System.arraycopy(payload, 0, plaintext, 8, payload.length);
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(PSK, "AES"), new GCMParameterSpec(128, iv));
        byte[] ciphertext = cipher.doFinal(plaintext);
        byte[] frame = new byte[4 + 12 + ciphertext.length];
        writeInt(frame, 0, 12 + ciphertext.length);
        System.arraycopy(iv, 0, frame, 4, 12);
        System.arraycopy(ciphertext, 0, frame, 16, ciphertext.length);
        return frame;
    }

    private static byte[] readFrame(InputStream in) throws IOException {
        byte[] header = new byte[4];
        if (!readFully(in, header, 4)) {
            return null;
        }
        int length = ((header[0] & 0xFF) << 24) | ((header[1] & 0xFF) << 16)
                | ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
        byte[] frame = new byte[4 + length];
        System.arraycopy(header, 0, frame, 0, 4);
        return readFully(in, frame, 4, length) ? frame : null;
    }

    private static boolean readFully(InputStream in, byte[] buffer, int length) throws IOException {
        return readFully(in, buffer, 0, length);
    }

    private static boolean readFully(InputStream in, byte[] buffer, int offset, int length) throws IOException {
        int read = 0;
        while (read < length) {
            int count = in.read(buffer, offset + read, length - read);
            if (count < 0) {
                return false;
            }
            read += count;
        }
        return true;
    }

    private static void writeInt(byte[] out, int offset, int value) {
        out[offset] = (byte) (value >>> 24);
        out[offset + 1] = (byte) (value >>> 16);
        out[offset + 2] = (byte) (value >>> 8);
        out[offset + 3] = (byte) value;
    }

    // Test scenario: 客户端只建连、不发任何字节也不发 FIN（进程崩溃/链路静默的半开连接），
    // 服务端读空闲超时后必须主动关闭连接并释放连接计数
    @Test
    void halfOpenConnectionIsReclaimedAfterReadTimeout() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        int idleTimeoutMillis = 400;
        YiANLinkServer server = new YiANLinkServer(
                new InetSocketAddress("127.0.0.1", 0), PSK, (payload, clientIp) -> payload,
                tracker, idleTimeoutMillis);
        server.start();
        try (Socket socket = connect(server)) {
            socket.setSoTimeout(5_000);
            awaitCount(tracker, 1L, "半开连接建立后活跃计数应为 1");

            long startedAt = System.nanoTime();
            int eof = socket.getInputStream().read();
            long elapsedMillis = (System.nanoTime() - startedAt) / 1_000_000L;

            assertEquals(-1, eof, "服务端读超时后应主动关闭连接，客户端读到 EOF");
            assertTrue(elapsedMillis >= idleTimeoutMillis - 50L,
                    "回收不应早于配置的读超时，实际耗时=" + elapsedMillis + "ms");
            assertTrue(elapsedMillis < idleTimeoutMillis + 5_000L,
                    "回收不应无限期挂起，实际耗时=" + elapsedMillis + "ms");
            awaitCount(tracker, 0L, "读超时回收后活跃计数必须归零");
        } finally {
            server.close();
        }
        assertEquals(0L, tracker.activeCount(YiANLinkServer.PROTOCOL), "全部连接结束后计数必须归零");
    }

    // Test scenario: 客户端只发送 2 字节长度头的一半后静默（帧读到一半卡住且不发 FIN），
    // 读帧中途超时同样走 SocketTimeoutException -> finally 路径，连接计数归零
    @Test
    void partialFrameThenSilenceIsReclaimedAfterReadTimeout() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        YiANLinkServer server = new YiANLinkServer(
                new InetSocketAddress("127.0.0.1", 0), PSK, (payload, clientIp) -> payload,
                tracker, 400);
        server.start();
        try (Socket socket = connect(server)) {
            socket.getOutputStream().write(new byte[]{0x00, 0x00});
            socket.getOutputStream().flush();
            awaitCount(tracker, 1L, "半帧连接建立后活跃计数应为 1");

            socket.setSoTimeout(5_000);
            assertEquals(-1, socket.getInputStream().read(), "帧读到一半超时后服务端应关闭连接");
            awaitCount(tracker, 0L, "半帧静默连接超时回收后计数必须归零");
        } finally {
            server.close();
        }
        assertEquals(0L, tracker.activeCount(YiANLinkServer.PROTOCOL), "服务关闭后计数必须归零");
    }

    // Test scenario: 生产默认读超时为 60 秒；静默连接在远小于 60 秒的观察窗口内不得被误回收
    @Test
    void defaultReadTimeoutKeepsSilentConnectionForSixtySeconds() throws Exception {
        assertEquals(60_000, YiANLinkServer.DEFAULT_READ_TIMEOUT_MILLIS, "生产默认读超时必须为 60 秒");

        ConnectionsTracker tracker = new ConnectionsTracker();
        YiANLinkServer server = new YiANLinkServer(
                new InetSocketAddress("127.0.0.1", 0), PSK, (payload, clientIp) -> payload, tracker);
        server.start();
        try (Socket socket = connect(server)) {
            socket.setSoTimeout(1_500);
            awaitCount(tracker, 1L, "默认为 60 秒超时时，连接建立后计数应为 1");
            long observedAt = System.nanoTime();
            try {
                assertEquals(-1, socket.getInputStream().read(), "1.5 秒内不应被服务端回收");
            } catch (java.net.SocketTimeoutException expected) {
                // 预期：默认超时远大于观察窗口，客户端读一直等待，且必须真的等满整个观察窗口
                long elapsedMillis = (System.nanoTime() - observedAt) / 1_000_000L;
                assertTrue(elapsedMillis >= 1_400L,
                        "客户端读必须等满 1.5 秒观察窗口，实际耗时=" + elapsedMillis + "ms");
            }
            assertEquals(1L, tracker.activeCount(YiANLinkServer.PROTOCOL),
                    "默认 60 秒超时未到，活跃计数应保持 1");
        }
        awaitCount(tracker, 0L, "客户端正常关闭后计数应归零");
        server.close();
    }

    // Test scenario: 构造参数非法时必须快速失败（PSK 非 256 位、读超时非正数、必填依赖为 null）
    @Test
    void constructorRejectsInvalidArguments() {
        InetSocketAddress address = new InetSocketAddress("127.0.0.1", 0);
        YiANLinkHandler handler = (payload, clientIp) -> payload;
        assertThrows(NullPointerException.class,
                () -> new YiANLinkServer(null, PSK, handler), "bindAddress 为 null 必须拒绝");
        assertThrows(NullPointerException.class,
                () -> new YiANLinkServer(address, PSK, null), "handler 为 null 必须拒绝");
        assertThrows(IllegalArgumentException.class,
                () -> new YiANLinkServer(address, new byte[16], handler), "短 PSK 必须拒绝");
        assertThrows(IllegalArgumentException.class,
                () -> new YiANLinkServer(address, null, handler), "null PSK 必须拒绝");
        assertThrows(IllegalArgumentException.class,
                () -> new YiANLinkServer(address, PSK, handler, null, 0), "读超时必须大于 0");
        assertThrows(IllegalArgumentException.class,
                () -> new YiANLinkServer(address, PSK, handler, null, -1), "负读超时必须拒绝");
    }

    // Test scenario: 重复 start 必须拒绝，stop/close 幂等且不会残留监听地址
    @Test
    void startTwiceIsRejectedAndCloseIsIdempotent() throws Exception {
        YiANLinkServer server = startServer((payload, clientIp) -> payload);
        try {
            assertThrows(IllegalStateException.class, server::start, "重复启动必须抛 IllegalStateException");
            assertTrue(server.isRunning(), "重复启动被拒绝后服务仍应保持运行");
            server.stop();
            assertFalse(server.isRunning(), "stop 后 running 必须为 false");
            assertNull(server.localAddress(), "stop 后监听地址必须失效");
            server.close();
            server.close();
            assertNull(server.localAddress(), "重复 close 必须保持幂等");
        } finally {
            server.close();
        }
    }

    // Test scenario: 绑定不可用地址时 start 必须失败、running 复位且不暴露监听地址
    @Test
    void startFailsWhenBindAddressIsUnavailable() {
        YiANLinkServer server = new YiANLinkServer(
                new InetSocketAddress("203.0.113.1", 0), PSK, (payload, clientIp) -> payload);
        assertThrows(IOException.class, server::start, "绑定不可用地址必须抛 IOException");
        assertFalse(server.isRunning(), "绑定失败后 running 必须复位");
        assertNull(server.localAddress(), "绑定失败后不得暴露监听地址");
        server.close();
        assertNull(server.localAddress(), "绑定失败后 close 仍应幂等");
    }

    // Test scenario: handler 抛 RuntimeException 时只丢弃当前帧，连接保持可用并继续处理后续帧
    @Test
    void handlerExceptionKeepsConnectionAlive() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        try (YiANLinkServer server = startServer((payload, clientIp) -> {
            if (calls.incrementAndGet() == 1) {
                throw new IllegalStateException("boom");
            }
            return "after".getBytes();
        })) {
            try (Socket socket = connect(server)) {
                socket.getOutputStream().write(YiANLinkCrypto.encrypt("boom".getBytes(), 31, PSK));
                socket.getOutputStream().flush();
                socket.getOutputStream().write(YiANLinkCrypto.encrypt("ok".getBytes(), 32, PSK));
                socket.getOutputStream().flush();

                byte[] reply = readFrame(socket.getInputStream());
                assertNotNull(reply, "业务异常后连接应继续处理后续帧");
                YiANLinkCrypto.DecryptedFrame frame = YiANLinkCrypto.decryptFrame(reply, PSK);
                assertNotNull(frame);
                assertEquals(32, frame.streamId(), "回包必须对应异常之后的那一帧");
                assertArrayEquals("after".getBytes(), frame.payload());
                assertEquals(2, calls.get(), "异常帧与后续帧都必须进入 handler");
                assertFalse(socket.isClosed(), "业务异常不应关闭连接");
            }
        }
    }

    // Test scenario: 长度头声明了合法帧长但只发送部分负载后客户端断开，
    // 读全帧失败后连接结束，活跃计数必须归零
    @Test
    void truncatedFrameAfterHeaderEndsConnection() throws Exception {
        ConnectionsTracker tracker = new ConnectionsTracker();
        YiANLinkServer server = new YiANLinkServer(
                new InetSocketAddress("127.0.0.1", 0), PSK, (payload, clientIp) -> payload, tracker);
        server.start();
        try {
            Socket socket = connect(server);
            try {
                int declaredBody = YiANLinkCrypto.IV_LENGTH + YiANLinkCrypto.TAG_BITS / 8 + 1;
                byte[] header = {
                        (byte) (declaredBody >>> 24), (byte) (declaredBody >>> 16),
                        (byte) (declaredBody >>> 8), (byte) declaredBody};
                socket.getOutputStream().write(header);
                socket.getOutputStream().write(new byte[]{0x01, 0x02, 0x03});
                socket.getOutputStream().flush();
                awaitCount(tracker, 1L, "截断帧连接建立后计数应为 1");
            } finally {
                socket.close();
            }
            awaitCount(tracker, 0L, "负载不完整导致读帧失败后计数必须归零");
        } finally {
            server.close();
        }
        assertEquals(0L, tracker.activeCount(YiANLinkServer.PROTOCOL), "服务关闭后计数必须归零");
    }
}
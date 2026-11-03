package com.example.dns.proxy.yianlink;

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
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
            rebind.bind(address);
        }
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
}
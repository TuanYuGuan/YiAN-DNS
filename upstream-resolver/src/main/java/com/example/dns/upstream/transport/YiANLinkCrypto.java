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

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * YiAN-Link 报文加密工具（纯 JDK：javax.crypto，AES-256-GCM 走 CPU AES-NI 硬件加速）。
 *
 * <p>线路帧格式（大端序）：[4B Length][12B IV][N B 密文(含 16B GCM Tag)]，
 * 其中 Length = 12 + N，即 Length 字段之后到帧尾的全部字节数。
 *
 * <p>明文格式：[4B 时间戳(epoch 秒)][4B StreamId][业务数据]。
 *
 * <p>容错约定：
 * <ul>
 *   <li>解密失败（含 AEADBadTagException、帧长非法）→ 抛 {@link CryptoException}，调用方必须断开该 TCP 连接；</li>
 *   <li>时间戳偏差超过 {@value #MAX_CLOCK_SKEW_SECONDS} 秒 → 静默丢弃，decrypt 返回 null（不断连接）。</li>
 * </ul>
 *
 * <p>本类为协议单一实现，服务端（dns-proxy {@code YiANLinkServer}）与上游客户端
 * （{@link YiANLinkUpstreamTransport}）共用；防重放窗口语义双向一致。</p>
 *
 * <p>线程安全：所有方法可被多线程/虚拟线程并发调用（Cipher 走 ThreadLocal 复用，IV 每帧随机生成）。
 */
public final class YiANLinkCrypto {

    /** GCM 推荐 IV 长度（字节）。 */
    public static final int IV_LENGTH = 12;
    /** GCM 认证标签位数。 */
    public static final int TAG_BITS = 128;
    /** 明文固定头：4B 时间戳 + 4B StreamId。 */
    public static final int PLAIN_HEADER_LENGTH = 8;
    /** PSK 固定 256 位（32 字节原始密钥）。 */
    public static final int PSK_LENGTH = 32;
    /** 时间戳允许的最大偏差（秒），超出判定为重放/过期报文。 */
    public static final int MAX_CLOCK_SKEW_SECONDS = 60;
    /** 帧体上限：IV + 密文(含 Tag)。解密侧据此防恶意 Length 内存放大，业务数据上限 65511 字节。 */
    public static final int MAX_FRAME_BODY_BYTES = IV_LENGTH + 65_535;

    private static final int TAG_BYTES = TAG_BITS / 8;
    private static final int MAX_PAYLOAD_BYTES = MAX_FRAME_BODY_BYTES - IV_LENGTH - TAG_BYTES - PLAIN_HEADER_LENGTH;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final AtomicInteger STREAM_ID = new AtomicInteger(1);

    private static final ThreadLocal<Cipher> CIPHER = ThreadLocal.withInitial(() -> {
        try {
            return Cipher.getInstance("AES/GCM/NoPadding");
        } catch (Exception e) {
            throw new CryptoException("AES/GCM 引擎不可用", e);
        }
    });

    private YiANLinkCrypto() {
    }

    /** 解密结果：业务数据 + 对端 StreamId（服务端原路返回时复用）。 */
    public record DecryptedFrame(int streamId, byte[] payload) {
    }

    /** 协议/密码学错误：一旦出现即应断开当前 TCP 连接。 */
    public static final class CryptoException extends RuntimeException {
        public CryptoException(String message) {
            super(message);
        }

        public CryptoException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** 从配置读取 256 位 Base64 预共享密钥并校验长度。 */
    public static byte[] presharedKey(String base64Key) {
        byte[] raw = Base64.getDecoder().decode(Objects.requireNonNull(base64Key, "base64Key").trim());
        if (raw.length != PSK_LENGTH) {
            throw new IllegalArgumentException("PSK 解码后必须为 256 位（32 字节），当前 " + raw.length * 8 + " 位");
        }
        return raw;
    }

    /** 加密业务数据：自动生成时间戳与 StreamId，返回可直接写入 TCP 的完整帧。 */
    public static byte[] encrypt(byte[] payload, byte[] psk) {
        int id = STREAM_ID.getAndUpdate(cur -> cur == Integer.MAX_VALUE ? 1 : cur + 1);
        return encrypt(payload, id, psk);
    }

    /**
     * 加密业务数据：明文组装为 [时间戳][StreamId][payload] 后 AES-GCM 加密，
     * 返回 [4B Length][12B IV][密文(含 Tag)] 完整帧。
     */
    public static byte[] encrypt(byte[] payload, int streamId, byte[] psk) {
        Objects.requireNonNull(payload, "payload");
        SecretKeySpec key = requireKey(psk);
        if (payload.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("业务数据超限: " + payload.length + " > " + MAX_PAYLOAD_BYTES);
        }
        byte[] plaintext = new byte[PLAIN_HEADER_LENGTH + payload.length];
        writeInt(plaintext, 0, (int) (System.currentTimeMillis() / 1000L));
        writeInt(plaintext, 4, streamId);
        System.arraycopy(payload, 0, plaintext, PLAIN_HEADER_LENGTH, payload.length);

        byte[] iv = new byte[IV_LENGTH];
        RANDOM.nextBytes(iv);
        try {
            Cipher cipher = CIPHER.get();
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext);
            byte[] frame = new byte[4 + IV_LENGTH + ciphertext.length];
            writeInt(frame, 0, IV_LENGTH + ciphertext.length);
            System.arraycopy(iv, 0, frame, 4, IV_LENGTH);
            System.arraycopy(ciphertext, 0, frame, 4 + IV_LENGTH, ciphertext.length);
            return frame;
        } catch (java.security.GeneralSecurityException e) {
            throw new CryptoException("加密失败", e);
        }
    }
    /** 解密完整帧，返回业务数据；时间戳超差的报文返回 null（静默丢弃）。 */
    public static byte[] decrypt(byte[] packet, byte[] psk) {
        DecryptedFrame frame = decryptFrame(packet, psk);
        return frame == null ? null : frame.payload();
    }

    /**
     * 解密完整帧：校验 Length 与帧体一致性，提取 IV 做 AES-GCM 解密与 Tag 校验，
     * 再校验时间戳防重放。失败抛 {@link CryptoException}（断连接），过期返回 null。
     */
    public static DecryptedFrame decryptFrame(byte[] packet, byte[] psk) {
        Objects.requireNonNull(packet, "packet");
        SecretKeySpec key = requireKey(psk);
        if (packet.length < 4 + IV_LENGTH + TAG_BYTES) {
            throw new CryptoException("报文过短: " + packet.length);
        }
        int bodyLength = readInt(packet, 0);
        if (bodyLength < IV_LENGTH + TAG_BYTES || bodyLength > MAX_FRAME_BODY_BYTES) {
            throw new CryptoException("非法帧长: " + bodyLength);
        }
        if (bodyLength != packet.length - 4) {
            throw new CryptoException("帧长与报文不符: " + bodyLength + " != " + (packet.length - 4));
        }
        try {
            Cipher cipher = CIPHER.get();
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, packet, 4, IV_LENGTH));
            byte[] plaintext = cipher.doFinal(packet, 4 + IV_LENGTH, bodyLength - IV_LENGTH);
            if (plaintext.length < PLAIN_HEADER_LENGTH) {
                throw new CryptoException("明文过短: " + plaintext.length);
            }
            long timestamp = Integer.toUnsignedLong(readInt(plaintext, 0));
            long now = System.currentTimeMillis() / 1000L;
            if (Math.abs(now - timestamp) > MAX_CLOCK_SKEW_SECONDS) {
                return null;
            }
            int streamId = readInt(plaintext, 4);
            byte[] payload = Arrays.copyOfRange(plaintext, PLAIN_HEADER_LENGTH, plaintext.length);
            return new DecryptedFrame(streamId, payload);
        } catch (javax.crypto.AEADBadTagException e) {
            throw new CryptoException("GCM Tag 校验失败（密文被篡改或密钥不符）", e);
        } catch (java.security.GeneralSecurityException e) {
            throw new CryptoException("解密失败", e);
        }
    }

    private static SecretKeySpec requireKey(byte[] psk) {
        if (psk == null || psk.length != PSK_LENGTH) {
            throw new IllegalArgumentException("PSK 必须为 256 位（32 字节）原始密钥，当前: "
                    + (psk == null ? "null" : psk.length * 8 + " 位"));
        }
        return new SecretKeySpec(psk, "AES");
    }

    private static void writeInt(byte[] out, int offset, int value) {
        out[offset] = (byte) (value >>> 24);
        out[offset + 1] = (byte) (value >>> 16);
        out[offset + 2] = (byte) (value >>> 8);
        out[offset + 3] = (byte) value;
    }

    private static int readInt(byte[] in, int offset) {
        return ((in[offset] & 0xFF) << 24) | ((in[offset + 1] & 0xFF) << 16)
                | ((in[offset + 2] & 0xFF) << 8) | (in[offset + 3] & 0xFF);
    }
}
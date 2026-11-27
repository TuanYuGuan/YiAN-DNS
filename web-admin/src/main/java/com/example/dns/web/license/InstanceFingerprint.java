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

package com.example.dns.web.license;

import java.net.NetworkInterface;
import java.net.SocketException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

/**
 * 实例硬件指纹：采集物理网卡 MAC + 操作系统特征，经 SHA-256 生成匿名设备码。
 *
 * <p><b>隐私边界</b>：本类只在内存中短暂持有 MAC 明文，对外只输出
 * {@code SHA-256(特征串)} 的前 32 位十六进制；日志与 {@code instance.uuid}
 * 中<b>绝不出现</b>明文 MAC、主机名或客户端 IP。</p>
 *
 * <p><b>采集优先级</b>（{@link #createUuidCode()}）：</p>
 * <ol>
 *   <li>全部启用中的物理网卡 MAC（过滤回环、虚拟网卡、未启动、点对点、全零 MAC），
 *       排序后拼接以保证枚举顺序不影响结果；</li>
 *   <li>{@code os.arch} 与 {@code os.name} 参与哈希，降低无 MAC 容器内的碰撞概率。</li>
 * </ol>
 *
 * <p><b>降级契约</b>：容器内拿不到任何合法 MAC 时返回 {@link Optional#empty()}，
 * 由 {@link InstanceUuidManager} 改用 {@link UUID#randomUUID()} 兜底并落盘。</p>
 *
 * <p><b>启动耗时</b>：网卡枚举在独立守护线程执行，主线程最多等待
 * {@value #COLLECT_TIMEOUT_MILLIS} 毫秒（硬上限 2 秒）；超时立即放弃并降级，
 * 绝不阻塞 DNS 启动主线程。</p>
 */
public final class InstanceFingerprint {

    /** 设备码长度（SHA-256 十六进制前 32 位）。 */
    public static final int UUID_CODE_LENGTH = 32;

    /** 设备码格式：小写十六进制，长度固定 32。 */
    public static final Pattern UUID_CODE_PATTERN = Pattern.compile("^[0-9a-f]{32}$");

    /** 主线程等待指纹采集的硬上限（毫秒）。 */
    private static final long COLLECT_TIMEOUT_MILLIS = 2_000L;

    /** 网卡 MAC 最少字节数（6 字节为以太网标准）。 */
    private static final int MIN_MAC_BYTES = 6;

    private InstanceFingerprint() {
    }

    /**
     * 生成基于硬件特征的设备码。
     *
     * <p>采集在独立守护线程执行，主线程最多等待 2 秒；超时、线程中断或采集异常
     * 均返回空，交由调用方降级为随机 UUID。</p>
     *
     * @return 32 位小写十六进制设备码；无可用 MAC 或采集超时返回空
     */
    public static Optional<String> createUuidCode() {
        ExecutorService executor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "instance-fingerprint");
            thread.setDaemon(true);
            return thread;
        });
        Future<String> future = executor.submit(InstanceFingerprint::hardwareDigest);
        try {
            return Optional.ofNullable(future.get(COLLECT_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS));
        } catch (TimeoutException ex) {
            // 硬上限：网卡枚举异常缓慢（如虚拟化层卡死）时直接降级，绝不拖住启动
            future.cancel(true);
            return Optional.empty();
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        } catch (ExecutionException ex) {
            return Optional.empty();
        } finally {
            executor.shutdownNow();
        }
    }

    /**
     * 随机设备码兜底（容器内无 MAC 时使用），与 {@link #createUuidCode()} 输出同构。
     *
     * @return 32 位小写十六进制随机串
     */
    public static String randomUuidCode() {
        return UUID.randomUUID().toString().replace("-", "").toLowerCase(Locale.ROOT);
    }

    /**
     * 判断设备码格式是否合法（32 位小写十六进制）。
     *
     * @param uuidCode 待校验值（可为 {@code null}）
     * @return 合法返回 {@code true}
     */
    public static boolean isValidUuidCode(String uuidCode) {
        return uuidCode != null && UUID_CODE_PATTERN.matcher(uuidCode).matches();
    }

    /**
     * 执行一次硬件指纹采集与哈希（包级可见供测试）。
     *
     * @return 32 位设备码；无合法 MAC 返回 {@code null}
     */
    static String hardwareDigest() {
        List<String> macs = activeMacAddresses();
        if (macs.isEmpty()) {
            return null;
        }
        // MAC 排序后拼接：网络接口枚举顺序在不同 JVM/重启间可能变化
        Collections.sort(macs);
        String material = String.join(",", macs)
                + "|" + System.getProperty("os.arch", "")
                + "|" + System.getProperty("os.name", "");
        return sha256Hex(material).substring(0, UUID_CODE_LENGTH);
    }

    /**
     * 枚举启用中的物理网卡 MAC（过滤虚拟/回环/点对点/未启动/全零地址）。
     *
     * @return 十六进制 MAC 列表（可能为空）
     */
    static List<String> activeMacAddresses() {
        List<String> macs = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            if (interfaces == null) {
                return macs;
            }
            while (interfaces.hasMoreElements()) {
                NetworkInterface candidate = interfaces.nextElement();
                try {
                    if (!candidate.isUp()
                            || candidate.isLoopback()
                            || candidate.isVirtual()
                            || candidate.isPointToPoint()) {
                        continue;
                    }
                    byte[] mac = candidate.getHardwareAddress();
                    if (mac == null || mac.length < MIN_MAC_BYTES || allZero(mac)) {
                        continue;
                    }
                    macs.add(HexFormat.of().formatHex(mac));
                } catch (SocketException ignored) {
                    // 单个网卡读取失败不影响其他网卡
                }
            }
        } catch (SocketException ex) {
            System.err.println("[WARN] 读取网卡信息失败: " + ex.getMessage());
        }
        return macs;
    }

    private static boolean allZero(byte[] value) {
        for (byte b : value) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(input.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            // JDK 规范要求 SHA-256 必须存在；此处只做防御性兜底
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
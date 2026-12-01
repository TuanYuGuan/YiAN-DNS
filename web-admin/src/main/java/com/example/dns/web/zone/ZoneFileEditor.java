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

package com.example.dns.web.zone;

import com.example.dns.api.RecordType;
import com.example.dns.web.dto.ZoneRecordDto;
import com.example.dns.zone.IpAddress;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.MXRecord;
import org.xbill.DNS.Master;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.Record;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.TXTRecord;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.NoSuchElementException;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * BIND {@code .zone} 文件读写编辑器（管理面专用）。
 *
 * <p><b>追加语义：</b>添加/删除记录时先用 dnsjava {@link Master} 读取现有全部记录，
 * 修改内存列表后整体写回，<b>绝不直接覆盖原文件</b>，从而保证原有 SOA/NS/A/AAAA 等记录不丢失。</p>
 *
 * <p><b>原子写：</b>始终先写同目录 {@code .tmp-<uuid>} 临时文件，再用
 * {@link StandardCopyOption#ATOMIC_MOVE} 替换目标；文件系统不支持原子 move 时回退普通 move。
 * 这样 ZoneManager 的 watcher 即使恰好触发重载，也只会读到完整的旧文件或完整的新文件。</p>
 *
 * <p>输出格式为标准 BIND：{@code $TTL} + {@code $ORIGIN} + 每条 {@link Record#toString()}
 * （owner 为绝对名，rdata 由 dnsjava 生成）。TXT 的引号包裹与内部双引号转义、
 * MX 的目标域名 FQDN 补点均由 dnsjava {@link TXTRecord} / {@link MXRecord} 完成。</p>
 */
public final class ZoneFileEditor {

    /** 新增记录的默认 TTL（秒）。 */
    public static final int DEFAULT_TTL = 300;
    /** 空区骨架默认 TTL（秒）。 */
    public static final int EMPTY_ZONE_TTL = 3600;
    /**
     * 单个 TXT character-string 的字节上限（RFC 1035 §3.3.1 硬约束）：
     * 超长 TXT 按 {@link #TXT_MAX_TOTAL_BYTES} 前的每 255 字节自动切分为多串，
     * 以 BIND 标准的 {@code "第一段" "第二段"} 多引号串形态写入。
     */
    public static final int TXT_MAX_STRING_BYTES = 255;
    /** TXT 记录总长度上限（字节）：超过直接拒绝，防止恶意超大 SPF/DKIM 撑爆报文。 */
    public static final int TXT_MAX_TOTAL_BYTES = 4096;
    /** {@link #read(Path, Name, List)} 容错解析时允许的连续坏行上限：超限即中止。 */
    static final int MAX_CONSECUTIVE_BAD_LINES = 256;
    /** MX rdata 格式：优先级 + 目标域名。 */
    private static final Pattern MX_PATTERN = Pattern.compile("^(\\d{1,5})\\s+(\\S+)$");
    /** 允许通过管理面新增的记录类型。 */
    private static final List<String> WRITABLE_TYPES =
            List.of("A", "AAAA", "CNAME", "PTR", "TXT", "MX");

    private ZoneFileEditor() {
    }

    /**
     * 用 dnsjava Master 读取 Zone 文件全部记录。
     *
     * @param file   zone 文件
     * @param origin 初始 origin（文件内 {@code $ORIGIN} 会覆盖）
     * @return 记录列表（保持文件顺序）
     * @throws IOException 文件不存在/语法错误/读取失败
     */
    public static List<Record> read(Path file, Name origin) throws IOException {
        return read(file, origin, null);
    }

    /**
     * 容错读取 Zone 文件：单行解析失败（如外部导入的超长 TXT、撕裂记录）时
     * <b>跳过坏行、收集警告并继续</b>，绝不因一条毒化记录让整个 Zone 的管理面
     * 读取接口 500。
     *
     * <p>仍完全基于 dnsjava {@link Master}（红线：禁止手写 .zone 字符串切分），
     * 仅在 {@code nextRecord()} 抛出 {@code TextParseException} 时捕获并跳过该行；
     * 连续坏行超过 {@link #MAX_CONSECUTIVE_BAD_LINES}（说明文件整体损坏而非单点
     * 问题）时中止并抛 {@link IOException}，避免死循环。磁盘 IO / 文件缺失等
     * {@link IOException} 不吞，保持原语义。</p>
     *
     * @param file     zone 文件
     * @param origin   初始 origin（文件内 {@code $ORIGIN} 会覆盖）
     * @param warnings 坏行警告收集器；传 null 时退化为 {@link #read(Path, Name)}
     *                 （坏行直接抛出，保持旧调用方语义）
     * @return 记录列表（保持文件顺序，坏行除外）
     * @throws IOException 文件不存在/读取失败/连续坏行超限
     */
    public static List<Record> read(Path file, Name origin, List<String> warnings)
            throws IOException {
        if (!Files.isRegularFile(file)) {
            throw new java.nio.file.NoSuchFileException(file.toString());
        }
        List<Record> records = new ArrayList<>();
        try (InputStream in = new BufferedInputStream(Files.newInputStream(file));
             Master master = new Master(in, origin, -1)) {
            master.disableIncludes();
            int consecutiveBadLines = 0;
            while (true) {
                Record record;
                try {
                    record = master.nextRecord();
                } catch (org.xbill.DNS.TextParseException e) {
                    if (warnings == null || ++consecutiveBadLines > MAX_CONSECUTIVE_BAD_LINES) {
                        throw e;
                    }
                    warnings.add("记录解析失败已跳过: " + e.getMessage());
                    continue;
                }
                consecutiveBadLines = 0;
                if (record == null) {
                    break;
                }
                records.add(record);
            }
        }
        return records;
    }

    /**
     * 读取记录并转换为 Web DTO（相对主机名）。
     *
     * @param records 记录列表
     * @param origin  zone origin
     * @return 不可变 DTO 列表；不支持的类型跳过
     */
    public static List<ZoneRecordDto> toDtos(List<Record> records, Name origin) {
        List<ZoneRecordDto> result = new ArrayList<>(records.size());
        for (Record record : records) {
            RecordType type;
            try {
                type = RecordType.fromCode(record.getType());
            } catch (IllegalArgumentException e) {
                continue;
            }
            result.add(new ZoneRecordDto(relativeName(record.getName(), origin),
                    type.name(), (int) Math.min(record.getTTL(), Integer.MAX_VALUE),
                    valueOf(record, type)));
        }
        return List.copyOf(result);
    }

    /**
     * 追加一条记录并原子写回完整数据集。
     *
     * @param file   目标 zone 文件
     * @param origin zone origin
     * @param record 新记录（owner 必须是绝对名）
     * @return 写回后的完整记录列表
     * @throws IOException              读取/写入失败
     * @throws IllegalArgumentException 记录已存在或 CNAME 冲突
     */
    public static List<Record> add(Path file, Name origin, Record record) throws IOException {
        List<Record> records = read(file, origin);
        for (Record existing : records) {
            if (!existing.getName().equals(record.getName())) {
                continue;
            }
            if (existing.getType() == record.getType()
                    && existing.rdataToString().equals(record.rdataToString())) {
                throw new IllegalArgumentException("记录已存在");
            }
            if (existing.getType() == org.xbill.DNS.Type.CNAME
                    || record.getType() == org.xbill.DNS.Type.CNAME) {
                throw new IllegalArgumentException("CNAME 不能与其它记录共存");
            }
        }
        records.add(record);
        writeAtomically(file, zoneText(records, origin));
        return records;
    }

    /**
     * 删除第一条匹配 owner+type 的记录并原子写回（兼容旧调用）。
     *
     * @param file     目标 zone 文件
     * @param origin   zone origin
     * @param owner    绝对 owner
     * @param typeCode 记录类型编码
     * @return 写回后的完整记录列表
     * @throws IOException            读取/写入失败
     * @throws NoSuchElementException 记录不存在
     */
    public static List<Record> delete(Path file, Name origin, Name owner, int typeCode)
            throws IOException {
        return delete(file, origin, owner, typeCode, null);
    }

    /**
     * 删除匹配 owner+type 的记录并原子写回；value 非空时按 DTO value 精确匹配，
     * 用于前端删除“第 X 条”同名同类型记录，避免误删第一条。
     *
     * @param file     目标 zone 文件
     * @param origin   zone origin
     * @param owner    绝对 owner
     * @param typeCode 记录类型编码
     * @param value    DTO value（A/AAAA 为 IP，TXT/MX 为 rdata 文本等）；null/空表示删第一条
     * @return 写回后的完整记录列表
     * @throws IOException              读取/写入失败
     * @throws NoSuchElementException   记录不存在或值不匹配
     */
    public static List<Record> delete(Path file, Name origin, Name owner, int typeCode,
                                      String value) throws IOException {
        List<Record> records = read(file, origin);
        RecordType type = null;
        if (value != null && !value.isBlank()) {
            try {
                type = RecordType.fromCode(typeCode);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("不支持的记录类型: " + typeCode, e);
            }
        }
        int index = -1;
        for (int i = 0; i < records.size(); i++) {
            Record record = records.get(i);
            if (!record.getName().equals(owner) || record.getType() != typeCode) {
                continue;
            }
            if (type != null && !valueOf(record, type).equals(value)) {
                continue;
            }
            index = i;
            break;
        }
        if (index < 0) {
            throw new NoSuchElementException(
                    value == null || value.isBlank() ? "记录不存在" : "记录不存在或值不匹配");
        }
        records.remove(index);
        writeAtomically(file, zoneText(records, origin));
        return records;
    }

    /**
     * 创建空区骨架（SOA + NS），保证 ZoneManager 加载后可在状态页看到该区。
     *
     * @param file     zone 文件
     * @param zoneName 区名（会被规范化）
     * @throws IOException 写入失败
     */
    public static void createEmpty(Path file, String zoneName) throws IOException {
        String name = normalizeZoneName(zoneName);
        String origin = name + ".";
        String text = "$TTL " + EMPTY_ZONE_TTL + "\n"
                + "$ORIGIN " + origin + "\n"
                + "@ IN SOA ns1." + origin + " admin." + origin
                + " ( 1 3600 600 86400 300 )\n"
                + "@ IN NS ns1." + origin + "\n";
        Files.createDirectories(file.getParent());
        writeAtomically(file, text);
    }

    /**
     * 构造一条新记录。
     *
     * @param owner   绝对 owner
     * @param rawType A/AAAA/CNAME/PTR/TXT/MX
     * @param rawTtl  TTL；null 时使用 {@link #DEFAULT_TTL}
     * @param value   IPv4/IPv6/目标域名/TXT 文本/MX 的 “优先级 域名”
     * @param origin  zone origin（保留参数用于后续扩展相对名）
     * @return dnsjava Record
     * @throws IOException              名称解析失败
     * @throws IllegalArgumentException 类型/值非法
     */
    public static Record newRecord(Name owner, String rawType, Integer rawTtl,
                                   String value, Name origin) throws IOException {
        int ttl = rawTtl == null ? DEFAULT_TTL : rawTtl;
        if (ttl < 0) {
            throw new IllegalArgumentException("TTL 不能为负数");
        }
        String type = rawType == null ? "" : rawType.trim().toUpperCase(Locale.ROOT);
        String content = value == null ? "" : value.trim();
        if (content.isEmpty()) {
            throw new IllegalArgumentException("记录值不能为空");
        }
        if (!WRITABLE_TYPES.contains(type)) {
            throw new IllegalArgumentException("仅支持 A/AAAA/CNAME/PTR/TXT/MX 记录");
        }
        return switch (type) {
            case "A" -> new ARecord(owner, DClass.IN, ttl, address(content, 4));
            case "AAAA" -> new AAAARecord(owner, DClass.IN, ttl, address(content, 6));
            case "CNAME" -> {
                Name target = targetName(content);
                if (target.equals(owner)) {
                    throw new IllegalArgumentException("CNAME 不能指向自身");
                }
                yield new CNAMERecord(owner, DClass.IN, ttl, target);
            }
            case "PTR" -> new PTRRecord(owner, DClass.IN, ttl, targetName(content));
            case "TXT" -> new TXTRecord(owner, DClass.IN, ttl, txtStrings(content));
            case "MX" -> {
                MxValue mx = parseMx(content);
                yield new MXRecord(owner, DClass.IN, ttl, mx.priority(), mx.target());
            }
            default -> throw new IllegalArgumentException("仅支持 A/AAAA/CNAME/PTR/TXT/MX 记录");
        };
    }

    /**
     * 仅校验 MX rdata 格式（优先级 0..65535 + 目标 FQDN）。
     * 供 ZoneController 在构造记录前做显式前置校验。
     *
     * @param raw MX 文本，如 {@code 10 mail.example.com.}
     * @throws IllegalArgumentException 格式非法
     */
    public static void validateMx(String raw) {
        parseMx(raw);
    }

    /**
     * 将相对主机名转换为绝对 owner。
     *
     * @param host   {@code @}、{@code www}、{@code *.wild} 或绝对名（带尾点）
     * @param origin zone origin
     * @return 绝对 Name
     * @throws IOException              名称语法错误
     * @throws IllegalArgumentException host 越界或含非法通配符
     */
    public static Name toOwnerName(String host, Name origin) throws IOException {
        String value = host == null ? "" : host.trim();
        if (value.isEmpty() || "@".equals(value)) {
            return origin;
        }
        if (value.contains("/") || value.contains("\\") || value.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException("主机名包含非法字符");
        }
        Name name = value.endsWith(".")
                ? Name.fromString(value)
                : Name.fromString(value, origin);
        if (!name.subdomain(origin)) {
            throw new IllegalArgumentException("主机名不属于当前 Zone: " + value);
        }
        for (int i = 0; i < name.labels(); i++) {
            String label = name.getLabelString(i);
            if (label.contains("*") && !"*".equals(label)) {
                throw new IllegalArgumentException("通配符只能作为完整标签 *");
            }
        }
        return name;
    }

    /**
     * 规范化 Zone 名：小写、去尾点、校验标签长度与字符集。
     *
     * @param raw 原始区名
     * @return 规范化区名
     * @throws IllegalArgumentException 非法区名
     */
    public static String normalizeZoneName(String raw) {
        String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        while (value.endsWith(".")) {
            value = value.substring(0, value.length() - 1);
        }
        if (value.isEmpty() || value.length() > 253) {
            throw new IllegalArgumentException("Zone 名称长度非法");
        }
        for (String label : value.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63) {
                throw new IllegalArgumentException("Zone 名称包含空标签或超长标签");
            }
            if (label.startsWith("-") || label.endsWith("-")) {
                throw new IllegalArgumentException("Zone 标签不能以连字符开头或结尾");
            }
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                boolean allowed = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                        || c == '-' || c == '_';
                if (!allowed) {
                    throw new IllegalArgumentException("Zone 名称包含非法字符: " + c);
                }
            }
        }
        return value;
    }

    /**
     * 将 CIDR 转为网段视图目录名，例如 {@code 192.168.1.0/24 -> v4_192.168.1.0_24}。
     * IPv4 冒号/点原样编码；IPv6 先按 RFC 5952 压缩再冒号替换为下划线，
     * 例如 {@code 2001:db8::/32 -> v6_2001_db8__32}；主机位会被清零。
     * 存量非压缩风格目录名仍可被 {@code ViewDirectoryName.parse} 读出，不做迁移。
     *
     * @param raw CIDR 文本
     * @return 视图目录名
     * @throws IllegalArgumentException CIDR 非法
     */
    public static String viewNameFromCidr(String raw) {
        String value = raw == null ? "" : raw.trim();
        int slash = value.lastIndexOf('/');
        if (slash <= 0 || slash == value.length() - 1) {
            throw new IllegalArgumentException("CIDR 格式应为 address/prefix");
        }
        IpAddress parsed = IpAddress.parseLiteral(value.substring(0, slash));
        if (parsed == null) {
            throw new IllegalArgumentException("CIDR 地址非法");
        }
        int prefix;
        try {
            prefix = Integer.parseInt(value.substring(slash + 1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("CIDR 前缀非法");
        }
        int max = parsed.version() == 4 ? 32 : 128;
        if (prefix < 0 || prefix > max) {
            throw new IllegalArgumentException("CIDR 前缀越界（0.." + max + "）");
        }
        byte[] network = parsed.bytes().clone();
        int fullBytes = prefix / 8;
        int remainingBits = prefix % 8;
        for (int i = fullBytes; i < network.length; i++) {
            network[i] = 0;
        }
        if (remainingBits != 0 && fullBytes < network.length) {
            network[fullBytes] = (byte) (network[fullBytes] & (0xFF << (8 - remainingBits)));
        }
        try {
            String address;
            if (parsed.version() == 4) {
                address = InetAddress.getByAddress(network).getHostAddress();
            } else {
                String compact = compactIpv6(network);
                // 全零网络（::/0 等）保持未压缩列写，避免 "::" 与目录分隔符 _
                // 叠加出连续下划线，令 ViewDirectoryName.parse 无法还原（round-trip红线）。
                address = "::".equals(compact)
                        ? InetAddress.getByAddress(network).getHostAddress()
                        : compact;
            }
            String encoded = address.replace(':', '_');
            return (parsed.version() == 4 ? "v4_" : "v6_") + encoded + "_" + prefix;
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("CIDR 地址无法规范化", e);
        }
    }

    /**
     * RFC 5952 风格小写压缩 IPv6（字节级运算，不使用字符串切分）。
     * 仅最长全零段（长度 &gt;= 2 组）压缩为 {@code ::}，与 ViewDirectoryName
     * 注释约定的目录名（如 {@code v6_2001_db8__32}）对齐；
     * 实现在诊断目录 Ipv6Compact 10 例自测全 PASS 后平移。
     */
    static String compactIpv6(byte[] b) {
        int[] groups = new int[8];
        for (int i = 0; i < 8; i++) {
            groups[i] = ((b[2 * i] & 0xFF) << 8) | (b[2 * i + 1] & 0xFF);
        }
        int bestStart = -1;
        int bestLen = 0;
        int curStart = -1;
        int curLen = 0;
        for (int i = 0; i < 8; i++) {
            if (groups[i] == 0) {
                if (curStart < 0) {
                    curStart = i;
                }
                curLen++;
            } else {
                if (curLen > bestLen) {
                    bestStart = curStart;
                    bestLen = curLen;
                }
                curStart = -1;
                curLen = 0;
            }
        }
        if (curLen > bestLen) {
            bestStart = curStart;
            bestLen = curLen;
        }
        StringBuilder out = new StringBuilder();
        if (bestLen < 2) {
            for (int i = 0; i < 8; i++) {
                if (i > 0) {
                    out.append(':');
                }
                out.append(Integer.toHexString(groups[i]));
            }
            return out.toString();
        }
        for (int i = 0; i < bestStart; i++) {
            if (out.length() > 0) {
                out.append(':');
            }
            out.append(Integer.toHexString(groups[i]));
        }
        out.append("::");
        int tail = bestStart + bestLen;
        for (int i = tail; i < 8; i++) {
            if (i > tail) {
                out.append(':');
            }
            out.append(Integer.toHexString(groups[i]));
        }
        return out.toString();
    }

    /**
     * 原子写文本：同目录 tmp + ATOMIC_MOVE（不支持时回退普通 move）。
     *
     * @param file 目标文件
     * @param text 完整文件内容
     * @throws IOException 写入失败
     */
    public static void writeAtomically(Path file, String text) throws IOException {
        Path tmp = file.resolveSibling(file.getFileName() + ".tmp-" + UUID.randomUUID());
        try {
            Files.writeString(tmp, text, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            try {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    /**
     * DDNS 专用：把 owner 现有的 A/AAAA 记录替换为新地址并原子写回（防新建语义）。
     *
     * <p>规则：</p>
     * <ul>
     *   <li>owner 下不存在任何 A/AAAA 记录时抛 {@link NoSuchElementException}，<b>绝不新建</b>；</li>
     *   <li>owner 下存在 A/AAAA 但地址版本不匹配（如只有 A 却传入 IPv6）抛
     *       {@link IllegalArgumentException}；</li>
     *   <li>owner 下存在 CNAME 时抛 {@link IllegalArgumentException}
     *       （CNAME 不能与地址记录共存）；</li>
     *   <li>多条同类型记录（round-robin）时合并为一条并更新为新地址（保留原 TTL）。</li>
     * </ul>
     *
     * @param file    目标 zone 文件
     * @param origin  zone origin
     * @param owner   绝对 owner（要更新的完整域名）
     * @param address 新地址（IPv4 或 IPv6，类型与既有记录必须一致）
     * @return 写回后的完整记录列表
     * @throws IOException              读取/写入失败
     * @throws NoSuchElementException   owner 下没有已存在的 A/AAAA 记录
     * @throws IllegalArgumentException 版本不匹配或 CNAME 冲突
     */
    public static List<Record> updateAddressRecord(Path file, Name origin, Name owner,
                                                   InetAddress address) throws IOException {
        List<Record> records = read(file, origin);
        boolean wantIpv4 = address.getAddress().length == 4;
        int wantType = wantIpv4 ? org.xbill.DNS.Type.A : org.xbill.DNS.Type.AAAA;
        boolean hasAddress = false;
        int target = -1;
        long ttl = -1;
        List<Integer> extras = new ArrayList<>();
        for (int i = 0; i < records.size(); i++) {
            Record record = records.get(i);
            if (!record.getName().equals(owner)) {
                continue;
            }
            if (record.getType() == org.xbill.DNS.Type.CNAME) {
                throw new IllegalArgumentException("CNAME 不能与 A/AAAA 记录共存: " + owner);
            }
            if (record.getType() != org.xbill.DNS.Type.A
                    && record.getType() != org.xbill.DNS.Type.AAAA) {
                continue;
            }
            hasAddress = true;
            if (record.getType() == wantType) {
                if (target < 0) {
                    target = i;
                    ttl = record.getTTL();
                } else {
                    extras.add(i);
                }
            }
        }
        if (target < 0) {
            if (hasAddress) {
                throw new IllegalArgumentException(wantIpv4
                        ? "该域名只有 AAAA 记录，无法更新为 IPv4 地址: " + owner
                        : "该域名只有 A 记录，无法更新为 IPv6 地址: " + owner);
            }
            throw new NoSuchElementException("该域名没有已存在的 A/AAAA 记录: " + owner);
        }
        Record updated = wantIpv4
                ? new ARecord(owner, DClass.IN, ttl, address)
                : new AAAARecord(owner, DClass.IN, ttl, address);
        records.set(target, updated);
        // 倒序移除多余的 round-robin 记录（索引均在 target 之后，倒序删除安全）
        for (int i = extras.size() - 1; i >= 0; i--) {
            records.remove(extras.get(i).intValue());
        }
        writeAtomically(file, zoneText(records, origin));
        return records;
    }

    /**
     * 管理面更新一条已存在记录的 TTL 与值并原子写回（owner 与 type 锁死，不允许改名/改类型）。
     *
     * <p>定位规则（与 {@link #delete(Path, Name, Name, int, String)} 同款防呆）：</p>
     * <ul>
     *   <li>{@code oldValue} 非空：按 owner+type+DTO value 精确匹配唯一记录；</li>
     *   <li>{@code oldValue} 为空：owner+type 唯一时直接命中，存在多条同名同类型记录
     *       （round-robin 多值）时抛 {@link IllegalArgumentException}，要求调用方给出
     *       {@code oldValue} 精确锁定，防止改错条目；</li>
     *   <li>替换后的记录与其它存量记录（不同条目）内容完全一致时拒绝，
     *       防止把一条记录改成与另一条重复。</li>
     * </ul>
     *
     * @param file        目标 zone 文件
     * @param origin      zone origin
     * @param owner       绝对 owner（原记录名，禁止修改）
     * @param typeCode    记录类型编码（原类型，禁止修改）
     * @param oldValue    被编辑行的 DTO 原值；null/空表示按 owner+type 唯一定位
     * @param replacement 新记录（owner/type 必须与上二者一致，仅 TTL/值可变）
     * @return 写回后的完整记录列表（保持原顺序，原地替换）
     * @throws IOException              读取/写入失败
     * @throws NoSuchElementException   记录不存在或 oldValue 不匹配
     * @throws IllegalArgumentException replacement 越界（owner/type 不符）、多值歧义或与其它记录重复
     */
    public static List<Record> updateRecord(Path file, Name origin, Name owner, int typeCode,
                                            String oldValue, Record replacement) throws IOException {
        if (replacement == null) {
            throw new IllegalArgumentException("缺少替换记录");
        }
        if (!replacement.getName().equals(owner) || replacement.getType() != typeCode) {
            throw new IllegalArgumentException("更新记录不允许修改主机名或类型");
        }
        List<Record> records = read(file, origin);
        RecordType type = null;
        try {
            type = RecordType.fromCode(typeCode);
        } catch (IllegalArgumentException ignored) {
            // 不支持 DTO 化的类型无法按 value 匹配，oldValue 非空时保持原样抛记录不存在
        }
        int index = -1;
        int matches = 0;
        for (int i = 0; i < records.size(); i++) {
            Record record = records.get(i);
            if (!record.getName().equals(owner) || record.getType() != typeCode) {
                continue;
            }
            if (oldValue != null && !oldValue.isBlank()) {
                if (type == null || !valueOf(record, type).equals(oldValue)) {
                    continue;
                }
                index = i;
                matches = 1;
                break;
            }
            matches++;
            if (index < 0) {
                index = i;
            }
        }
        if (matches == 0) {
            throw new NoSuchElementException(
                    oldValue == null || oldValue.isBlank() ? "记录不存在" : "记录不存在或值不匹配");
        }
        if (matches > 1) {
            throw new IllegalArgumentException(
                    "该主机名下存在多条同类型记录，请提供原值精确锁定要修改的条目");
        }
        for (int i = 0; i < records.size(); i++) {
            if (i == index) {
                continue;
            }
            Record existing = records.get(i);
            if (existing.getName().equals(replacement.getName())
                    && existing.getType() == replacement.getType()
                    && existing.rdataToString().equals(replacement.rdataToString())) {
                throw new IllegalArgumentException("记录已存在，不能修改为重复内容");
            }
        }
        records.set(index, replacement);
        writeAtomically(file, zoneText(records, origin));
        return records;
    }

    /** 生成标准 BIND 文本：$TTL（SOA minimum 优先）+ $ORIGIN + 全部记录。 */
    private static String zoneText(List<Record> records, Name origin) {
        long defaultTtl = EMPTY_ZONE_TTL;
        for (Record record : records) {
            if (record instanceof SOARecord soa) {
                defaultTtl = soa.getMinimum();
                break;
            }
        }
        if (defaultTtl < 0 || defaultTtl > Integer.MAX_VALUE) {
            defaultTtl = EMPTY_ZONE_TTL;
        }
        StringBuilder builder = new StringBuilder(records.size() * 80);
        builder.append("$TTL ").append(defaultTtl).append('\n');
        builder.append("$ORIGIN ").append(origin).append('\n');
        for (Record record : records) {
            builder.append(record).append('\n');
        }
        return builder.toString();
    }

    /** 解析 MX rdata：优先级 + 目标域名；目标无尾点时补全为 FQDN。 */
    private static MxValue parseMx(String raw) {
        String text = raw == null ? "" : raw.trim();
        Matcher matcher = MX_PATTERN.matcher(text);
        if (!matcher.matches()) {
            throw new IllegalArgumentException(
                    "MX 格式应为：优先级 + 目标域名，如 10 mail.example.com.");
        }
        int priority;
        try {
            priority = Integer.parseInt(matcher.group(1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("MX 优先级必须为 0..65535 的整数");
        }
        if (priority < 0 || priority > 65535) {
            throw new IllegalArgumentException("MX 优先级必须为 0..65535 的整数");
        }
        String target = matcher.group(2);
        try {
            Name name = targetName(target);
            if (name.equals(Name.root)) {
                throw new IllegalArgumentException("MX 目标域名不能为根");
            }
            return new MxValue(priority, name);
        } catch (IOException e) {
            throw new IllegalArgumentException("MX 目标域名不是合法 FQDN: " + target, e);
        }
    }

    /** TXT 内容规范化：去掉可选外层引号，反转义 BIND 的 \" 与 \\。 */
    private static String txtContent(String raw) {
        String text = raw.trim();
        if (text.length() >= 2 && text.startsWith("\"") && text.endsWith("\"")) {
            text = text.substring(1, text.length() - 1);
        }
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\\' && i + 1 < text.length()) {
                out.append(text.charAt(++i));
            } else {
                out.append(c);
            }
        }
        if (out.isEmpty()) {
            throw new IllegalArgumentException("TXT 内容不能为空");
        }
        return out.toString();
    }

    /**
     * TXT 记录的 character-string 序列化（写入前防御性校验）：
     * <ul>
     *   <li>总长度（UTF-8 字节）超过 {@link #TXT_MAX_TOTAL_BYTES} 时直接抛
     *       {@link IllegalArgumentException}（{@code ZoneController} 转为 400）；</li>
     *   <li>总长度不超过 {@link #TXT_MAX_STRING_BYTES} 时保持单串（行为与旧版一致）；</li>
     *   <li>否则按 code point 边界切分为多个不超过 255 字节的串，{@link TXTRecord}
     *       以 BIND 标准的 {@code "第一段" "第二段"} 多引号形态写盘（RFC 1035 §3.3.1
     *       允许 TXT rdata 携带多个 character-string），读取侧 dnsjava 原生支持
     *       round-trip。按 code point 累计 UTF-8 字节数切分，中文等多字节字符
     *       不会被拆成半个字符。</li>
     * </ul>
     *
     * @param raw 用户输入的 TXT 原始文本（可含外层引号与 BIND 转义）
     * @return 非空的 character-string 序列
     * @throws IllegalArgumentException 空内容或超出总长度上限
     */
    static List<String> txtStrings(String raw) {
        String text = txtContent(raw);
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > TXT_MAX_TOTAL_BYTES) {
            throw new IllegalArgumentException(
                    "TXT 内容总长度 " + bytes.length + " 字节超过上限 " + TXT_MAX_TOTAL_BYTES);
        }
        if (bytes.length <= TXT_MAX_STRING_BYTES) {
            return List.of(text);
        }
        List<String> parts = new ArrayList<>();
        int start = 0;
        int accumulated = 0;
        for (int i = 0; i < text.length(); ) {
            int codePoint = text.codePointAt(i);
            int width = new String(Character.toChars(codePoint))
                    .getBytes(StandardCharsets.UTF_8).length;
            if (accumulated + width > TXT_MAX_STRING_BYTES) {
                parts.add(text.substring(start, i));
                start = i;
                accumulated = 0;
            }
            accumulated += width;
            i += Character.charCount(codePoint);
        }
        parts.add(text.substring(start));
        return List.copyOf(parts);
    }

    private static Name targetName(String value) throws IOException {
        String target = value.endsWith(".") ? value : value + ".";
        return Name.fromString(target);
    }

    private static InetAddress address(String value, int version) {
        IpAddress parsed = IpAddress.parseLiteral(value);
        if (parsed == null || parsed.version() != version) {
            throw new IllegalArgumentException(version == 4 ? "非法 IPv4 地址" : "非法 IPv6 地址");
        }
        if (version == 6 && isIpv4Compatible(parsed.bytes())) {
            // RFC 4291 §2.5.5.1 已废弃 IPv4-compatible 形态，注册处必须丢弃，
            // 否则同一逻辑地址会以 v4 / v6 两种身份进入视图匹配与应答编码。
            throw new IllegalArgumentException(
                    "非法 IPv6 地址：IPv4-compatible 形态（::x.x.x.x）已废弃，请使用点分 IPv4 或 ::ffff: 前缀: " + value);
        }
        try {
            return InetAddress.getByAddress(parsed.bytes());
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("IP 地址无法转换", e);
        }
    }

    /** RFC 4291 特殊地址 ::1（不属于 IPv4-compatible 块，RFC 明示不受废弃条款影响）。 */
    private static final byte[] IPV6_LOOPBACK = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };

    /**
     * 是否属于已废弃的 IPv4-compatible 块（高 96 位全零且尾 32 位承载 IPv4）。
     * 特殊地址 {@code ::}（全零）与 {@code ::1}（回环）按 RFC 不计入本块。
     */
    static boolean isIpv4Compatible(byte[] b) {
        for (int i = 0; i < 12; i++) {
            if (b[i] != 0) {
                return false;
            }
        }
        boolean allZeroTail = b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 0;
        return !allZeroTail && !Arrays.equals(b, IPV6_LOOPBACK);
    }

    /**
     * 新建记录缺省 TTL 取值：优先使用本区 SOA Minimum，无 SOA / 不可读 / 越界时
     * 回退 {@link #DEFAULT_TTL}；本方法绝不抛异常（文件缺失与损坏由写路径统一报错）。
     *
     * @param file   zone 文件
     * @param origin zone origin
     * @return 缺省 TTL 秒数
     */
    public static int zoneDefaultTtl(Path file, Name origin) {
        try {
            for (Record record : read(file, origin)) {
                if (record instanceof SOARecord soa) {
                    long minimum = soa.getMinimum();
                    return minimum >= 1 && minimum <= Integer.MAX_VALUE
                            ? (int) minimum : DEFAULT_TTL;
                }
            }
        } catch (IOException | RuntimeException ignored) {
            return DEFAULT_TTL;
        }
        return DEFAULT_TTL;
    }

    private static String relativeName(Name owner, Name origin) {
        String ownerText = owner.toString().toLowerCase(Locale.ROOT);
        String originText = origin.toString().toLowerCase(Locale.ROOT);
        if (ownerText.equals(originText)) {
            return "@";
        }
        String suffix = "." + originText;
        if (ownerText.endsWith(suffix)) {
            return ownerText.substring(0, ownerText.length() - suffix.length());
        }
        return ownerText;
    }

    private static String valueOf(Record record, RecordType type) {
        if (type == RecordType.A && record instanceof ARecord a) {
            return a.getAddress().getHostAddress();
        }
        if (type == RecordType.AAAA && record instanceof AAAARecord a) {
            // 与 ZoneFileParser.valueOf 同口径：IPv4-mapped 经 getHostAddress 退化为
            // 点分 IPv4 文本会同时破坏应答编码与 PUT records 编辑回路，rdataToString
            // 保留 ::ffff: 前缀形态（普通 v6 文本不变，IPv4 不回归）。
            return a.rdataToString();
        }
        if (type == RecordType.CNAME && record instanceof CNAMERecord cname) {
            return normalizeName(cname.getTarget());
        }
        if (type == RecordType.PTR && record instanceof PTRRecord ptr) {
            return normalizeName(ptr.getTarget());
        }
        if (type == RecordType.NS && record instanceof NSRecord ns) {
            return normalizeName(ns.getTarget());
        }
        return record.rdataToString();
    }

    private static String normalizeName(Name name) {
        String text = name.toString().toLowerCase(Locale.ROOT);
        if (".".equals(text)) {
            return ".";
        }
        while (text.endsWith(".")) {
            text = text.substring(0, text.length() - 1);
        }
        return text.isEmpty() ? "." : text;
    }

    /** 已校验的 MX 值：优先级 + 绝对目标域名。 */
    private record MxValue(int priority, Name target) {
    }
}
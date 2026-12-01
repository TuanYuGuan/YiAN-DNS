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

package com.example.dns.zone;

import com.example.dns.api.RecordType;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Master;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.Record;
import org.xbill.DNS.TextParseException;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * BIND {@code .zone} 文件解析器：<b>完全基于 dnsjava {@link Master}</b>。
 *
 * <p>禁止手写字符串切分：{@code $TTL}、{@code $ORIGIN}、{@code @}、括号续行、引号 TXT、
 * 转义字符等全部由 dnsjava 处理。解析器只做三件事：</p>
 * <ol>
 *   <li>用文件名推导初始 origin，供缺少 {@code $ORIGIN} 的文件解析相对名；</li>
 *   <li>逐条读取 {@link Record}，把 rdata 转成可无损回读的文本（{@code rdataToString()}）；</li>
 *   <li>用 SOA owner（若存在）校正 zone 名，并丢弃不属于该 zone 的记录。</li>
 * </ol>
 *
 * <p>安全约束：禁用 {@code $INCLUDE}（防止 zone 文件引用任意本地文件）、限制文件大小与记录条数。
 * 语法错误、未知记录类型、非 IN 类记录均转成 {@code problems}，<b>绝不向调用方抛异常</b>。</p>
 */
public final class ZoneFileParser {

    /** 单个 zone 文件大小上限：32 MiB。 */
    public static final long MAX_FILE_BYTES = 32L * 1024 * 1024;
    /** 单个文件记录条数上限：50 万。 */
    public static final int MAX_RECORDS = 500_000;
    /** 容错解析允许的连续坏行上限：超过说明文件整体损坏，中止解析防死循环。 */
    static final int MAX_CONSECUTIVE_BAD_LINES = 256;
    private static final String ZONE_SUFFIX = ".zone";

    /**
     * 解析单个文件。
     *
     * @param file zone 文件路径
     * @return 解析结果；任何异常都转换为 {@link ParsedZoneFile#problems()}，不抛出
     */
    public ParsedZoneFile parse(Path file) {
        String fileName = file.getFileName() == null ? "" : file.getFileName().toString();
        String derived = deriveZoneName(fileName);
        List<String> problems = new ArrayList<>();
        if (!Files.isRegularFile(file)) {
            problems.add("不是普通文件");
            return new ParsedZoneFile(derived, List.of(), problems);
        }
        long lastModified = 0L;
        try {
            lastModified = Files.getLastModifiedTime(file).toMillis();
        } catch (IOException ignored) {
            // 时间戳不可用时保留 0，Web 状态接口回退为快照加载时间
        }
        try {
            long size = Files.size(file);
            if (size > MAX_FILE_BYTES) {
                problems.add("文件超过 " + MAX_FILE_BYTES + " 字节上限: " + size);
                return new ParsedZoneFile(derived, List.of(), problems);
            }
        } catch (IOException e) {
            problems.add("无法读取文件大小: " + e.getMessage());
            return new ParsedZoneFile(derived, List.of(), problems);
        }

        Name initialOrigin = toOrigin(derived);
        List<ZoneRecord> records = new ArrayList<>();
        String soaOwner = null;
        try (InputStream raw = Files.newInputStream(file);
             InputStream in = new BufferedInputStream(raw);
             Master master = new Master(in, initialOrigin, -1)) {
            master.disableIncludes();
            int consecutiveBadLines = 0;
            while (true) {
                Record record;
                try {
                    record = master.nextRecord();
                } catch (TextParseException e) {
                    // 单行毒化（如超长 TXT 单串 > 255 字节）跳过该行继续：
                    // 绝不允许一条坏记录清空整个 Zone 导致全域 NXDOMAIN（rcode=3）。
                    // 连续坏行超限说明文件整体损坏而非单点问题，中止解析防死循环。
                    if (++consecutiveBadLines > MAX_CONSECUTIVE_BAD_LINES) {
                        problems.add("连续解析错误超过 " + MAX_CONSECUTIVE_BAD_LINES
                                + " 行，中止解析该文件: " + e.getMessage());
                        break;
                    }
                    problems.add("记录解析失败已跳过: " + e.getMessage());
                    continue;
                }
                consecutiveBadLines = 0;
                if (record == null) {
                    break;
                }
                if (records.size() >= MAX_RECORDS) {
                    problems.add("记录数超过 " + MAX_RECORDS + " 条上限，后续记录已忽略");
                    break;
                }
                if (record.getDClass() != DClass.IN) {
                    problems.add("非 IN 类记录已跳过: " + record.getName());
                    continue;
                }
                RecordType type;
                try {
                    type = RecordType.fromCode(record.getType());
                } catch (IllegalArgumentException e) {
                    problems.add("不支持的记录类型 " + record.getType()
                            + " 已跳过: " + record.getName());
                    continue;
                }
                String owner = normalizeName(record.getName());
                if (owner.isEmpty()) {
                    problems.add("根 owner 记录已跳过");
                    continue;
                }
                if (type == RecordType.SOA && soaOwner == null) {
                    soaOwner = owner;
                }
                long ttl = Math.min(Math.max(record.getTTL(), 0), Integer.MAX_VALUE);
                records.add(new ZoneRecord(owner, type, (int) ttl,
                        valueOf(record, type)));
            }
        } catch (IOException | RuntimeException e) {
            // 磁盘 IO / 非语法类异常仍整文件失败，避免半区数据污染权威视图
            problems.add("解析失败: " + e.getMessage());
            return new ParsedZoneFile(derived, List.of(), problems);
        }

        String zoneName = soaOwner != null ? soaOwner : derived;
        if (zoneName.isEmpty()) {
            problems.add("无法确定 zone origin（文件名不是合法域名且缺少 SOA/$ORIGIN）");
            return new ParsedZoneFile("", List.of(), problems);
        }
        if (!zoneName.equals(derived) && !derived.isEmpty()) {
            problems.add("SOA owner 与文件名不一致，按 SOA origin 使用: " + zoneName);
        }
        List<ZoneRecord> filtered = new ArrayList<>(records.size());
        for (ZoneRecord record : records) {
            if (ZoneData.isWithin(zoneName, record.owner())) {
                filtered.add(record);
            } else {
                problems.add("记录 owner 不属于 zone " + zoneName + "，已跳过: "
                        + record.owner());
            }
        }
        return new ParsedZoneFile(zoneName, filtered, problems, lastModified);
    }

    /** 文件名推导 zone 名：去掉 {@code .zone}、尾点并小写。 */
    static String deriveZoneName(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        if (!lower.endsWith(ZONE_SUFFIX)) {
            return "";
        }
        String name = lower.substring(0, lower.length() - ZONE_SUFFIX.length()).trim();
        while (name.endsWith(".")) {
            name = name.substring(0, name.length() - 1);
        }
        return name;
    }

    private static Name toOrigin(String zoneName) {
        if (zoneName.isEmpty()) {
            return Name.root;
        }
        try {
            return Name.fromString(zoneName.endsWith(".") ? zoneName : zoneName + ".");
        } catch (TextParseException e) {
            return Name.root;
        }
    }

    private static String valueOf(Record record, RecordType type) {
        if (type == RecordType.A && record instanceof ARecord a) {
            return a.getAddress().getHostAddress();
        }
        if (type == RecordType.AAAA && record instanceof AAAARecord aaaa) {
            // IPv4-mapped（::ffff:a.b.c.d）经 getAddress().getHostAddress() 会退化为
            // 点分 IPv4 文本（类型仍是 AAAA），导致编码层 Record.fromString(AAAA, …)
            // 必抛、权威应答静默丢记录；rdataToString 保留 dnsjava 可无损回读形态，
            // 普通 IPv6 输出文本与旧实现逐字符一致（实测），IPv4 路径零影响。
            return aaaa.rdataToString();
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
        // TXT/MX/SRV/SOA 等保留 dnsjava 规范文本，编码层用 Record.fromString 无损回读
        return record.rdataToString();
    }

    /** 主机名规范化：小写、去尾点；根返回 "."。 */
    static String normalizeName(Name name) {
        String text = name.toString().toLowerCase(Locale.ROOT);
        if (".".equals(text)) {
            return ".";
        }
        while (text.endsWith(".")) {
            text = text.substring(0, text.length() - 1);
        }
        return text.isEmpty() ? "." : text;
    }
}
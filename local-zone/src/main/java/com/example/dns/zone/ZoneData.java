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

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 单个权威区的不可变记录索引（域名树）。
 *
 * <p>树按 QNAME 标签正序组织：apex 为根，向下逐级展开。每个节点保存
 * {@code exists}（含 empty non-terminal）与该名称下的记录。查询采用 RFC 1034 语义：</p>
 * <ol>
 *   <li>先做精确查找；命中节点后按 QTYPE 取记录，无该类型但存在 CNAME 时返回 CNAME；</li>
 *   <li>精确查找失败时，从最长真后缀向上寻找 closest encloser，再检查其 {@code *} 子节点；</li>
 *   <li>通配符命中后 owner 由调用方替换为真实 QNAME；</li>
 *   <li>closest encloser 无通配符时返回 NXDOMAIN；名称存在但类型不存在时返回 NODATA。</li>
 * </ol>
 *
 * <p>实例构建完成后只读，由 {@link ZoneView}/{@link ZoneSnapshot} 经 volatile 安全发布。</p>
 */
public final class ZoneData {

    private final String origin;
    private final NameNode root;
    private final int recordCount;
    private final long lastModifiedEpochMs;

    private ZoneData(String origin, NameNode root, int recordCount, long lastModifiedEpochMs) {
        this.origin = origin;
        this.root = root;
        this.recordCount = recordCount;
        this.lastModifiedEpochMs = lastModifiedEpochMs;
    }

    /**
     * 从解析结果构建权威区。
     *
     * <p>处理规则：</p>
     * <ul>
     *   <li>owner 必须位于 zone origin 之下，越界记录丢弃；</li>
     *   <li>CNAME 不得与其它类型共存，冲突时保留 CNAME 并告警；同一名称多条 CNAME 只保留第一条；</li>
     *   <li>同 owner/type/value 的重复记录去重。</li>
     * </ul>
     *
     * @param file     解析结果，{@link ParsedZoneFile#zoneName()} 为空时返回 null
     * @param warnings 构建告警输出
     * @return 不可变权威区；无法构建时为 null
     */
    public static ZoneData build(ParsedZoneFile file, List<String> warnings) {
        String origin = file.zoneName();
        if (origin == null || origin.isEmpty()) {
            warnings.add("zone origin 为空，已跳过");
            return null;
        }
        Map<String, Map<RecordType, List<ZoneRecord>>> byOwner = new LinkedHashMap<>();
        for (ZoneRecord record : file.records()) {
            if (!isWithin(origin, record.owner())) {
                warnings.add("记录 owner 不属于 zone " + origin + "，已跳过: " + record.owner());
                continue;
            }
            byOwner.computeIfAbsent(record.owner(), key -> new EnumMap<>(RecordType.class))
                    .computeIfAbsent(record.type(), key -> new ArrayList<>())
                    .add(record);
        }

        NameNode root = new NameNode();
        root.exists = true;
        int accepted = 0;
        for (Map.Entry<String, Map<RecordType, List<ZoneRecord>>> entry : byOwner.entrySet()) {
            String owner = entry.getKey();
            Map<RecordType, List<ZoneRecord>> normalized = normalize(owner, entry.getValue(), warnings);
            List<String> labels = relativeLabels(origin, owner);
            if (labels == null) {
                warnings.add("非法 owner，已跳过: " + owner);
                continue;
            }
            NameNode node = root;
            // 按 DNS 层级组织：最右标签（TLD 方向）在上，逐级向下。
            // 这样 *.wild.example.com 的 * 是 wild.example.com 的子节点，
            // closest encloser 的 wildcard 检查才符合 RFC 1034。
            for (int i = labels.size() - 1; i >= 0; i--) {
                node.exists = true;
                node = node.children.computeIfAbsent(labels.get(i), key -> new NameNode());
            }
            node.exists = true;
            if (node.records != null) {
                warnings.add("重复 owner，记录已合并: " + owner);
            }
            node.records = merge(node.records, normalized);
            for (List<ZoneRecord> records : normalized.values()) {
                accepted += records.size();
            }
        }
        return new ZoneData(origin, root, accepted, file.lastModifiedEpochMs());
    }

    /** 权威区名（小写无尾点）。 */
    public String origin() {
        return origin;
    }

    /** 去重后的记录条数。 */
    public int recordCount() {
        return recordCount;
    }

    /** 源文件最后修改时间（epoch 毫秒）；未知时为 0。 */
    public long lastModifiedEpochMs() {
        return lastModifiedEpochMs;
    }

    /**
     * 在该权威区内查询。
     *
     * @param qname 已规范化 QNAME（小写无尾点）
     * @param qtype 查询类型
     * @return 查询结果，永不为 null
     */
    public Lookup lookup(String qname, RecordType qtype) {
        List<String> labels = relativeLabels(origin, qname);
        if (labels == null) {
            return NxDomain.INSTANCE;
        }
        NameNode exact = find(labels);
        if (exact != null) {
            return lookupNode(exact, qtype);
        }
        // RFC 1034 closest encloser：从最长真后缀开始，找到第一个存在的名称
        for (int drop = 1; drop <= labels.size(); drop++) {
            NameNode encloser = find(labels.subList(drop, labels.size()));
            if (encloser != null) {
                NameNode wildcard = encloser.children.get("*");
                if (wildcard != null) {
                    return lookupNode(wildcard, qtype);
                }
                return NxDomain.INSTANCE;
            }
        }
        return NxDomain.INSTANCE;
    }

    private static Lookup lookupNode(NameNode node, RecordType qtype) {
        Map<RecordType, List<ZoneRecord>> records = node.records;
        if (records == null || records.isEmpty()) {
            return NoData.INSTANCE;
        }
        List<ZoneRecord> cnames = records.get(RecordType.CNAME);
        if (cnames != null && !cnames.isEmpty()) {
            ZoneRecord cname = cnames.get(0);
            if (qtype == RecordType.CNAME || qtype == RecordType.ANY) {
                return new Found(List.of(cname));
            }
            return new Cname(cname);
        }
        if (qtype == RecordType.ANY) {
            List<ZoneRecord> all = new ArrayList<>();
            for (List<ZoneRecord> list : records.values()) {
                all.addAll(list);
            }
            return all.isEmpty() ? NoData.INSTANCE : new Found(List.copyOf(all));
        }
        List<ZoneRecord> wanted = records.get(qtype);
        return wanted == null || wanted.isEmpty() ? NoData.INSTANCE : new Found(wanted);
    }

    private NameNode find(List<String> labels) {
        NameNode node = root;
        for (int i = labels.size() - 1; i >= 0; i--) {
            node = node.children.get(labels.get(i));
            if (node == null) {
                return null;
            }
        }
        return node;
    }

    private static Map<RecordType, List<ZoneRecord>> normalize(
            String owner, Map<RecordType, List<ZoneRecord>> input, List<String> warnings) {
        Map<RecordType, List<ZoneRecord>> byType = input;
        List<ZoneRecord> cnames = byType.get(RecordType.CNAME);
        if (cnames != null && byType.size() > 1) {
            warnings.add("CNAME 与其它类型共存，已丢弃其它类型: " + owner);
            byType = new EnumMap<>(RecordType.class);
            byType.put(RecordType.CNAME, cnames);
        }
        if (cnames != null && cnames.size() > 1) {
            warnings.add("同一名称存在多条 CNAME，仅保留第一条: " + owner);
            byType.put(RecordType.CNAME, List.of(cnames.get(0)));
        }
        Map<RecordType, List<ZoneRecord>> frozen = new EnumMap<>(RecordType.class);
        for (Map.Entry<RecordType, List<ZoneRecord>> entry : byType.entrySet()) {
            Set<String> seen = new LinkedHashSet<>();
            List<ZoneRecord> unique = new ArrayList<>();
            for (ZoneRecord record : entry.getValue()) {
                if (seen.add(record.value())) {
                    unique.add(record);
                }
            }
            frozen.put(entry.getKey(), List.copyOf(unique));
        }
        return frozen;
    }

    private static Map<RecordType, List<ZoneRecord>> merge(
            Map<RecordType, List<ZoneRecord>> existing, Map<RecordType, List<ZoneRecord>> incoming) {
        if (existing == null) {
            return incoming;
        }
        Map<RecordType, List<ZoneRecord>> merged = new EnumMap<>(RecordType.class);
        merged.putAll(existing);
        for (Map.Entry<RecordType, List<ZoneRecord>> entry : incoming.entrySet()) {
            List<ZoneRecord> left = merged.get(entry.getKey());
            if (left == null) {
                merged.put(entry.getKey(), entry.getValue());
            } else {
                List<ZoneRecord> both = new ArrayList<>(left);
                both.addAll(entry.getValue());
                merged.put(entry.getKey(), List.copyOf(both));
            }
        }
        return merged;
    }

    /** owner 是否位于 origin 之下（含 origin 本身）。 */
    static boolean isWithin(String origin, String owner) {
        return owner.equals(origin) || owner.endsWith("." + origin);
    }

    /**
     * 计算 owner 相对 origin 的正序标签列表；owner 越界或标签非法时返回 null。
     * 允许单独一个 {@code *} 标签（通配符），其余标签不得含 {@code *}。
     */
    static List<String> relativeLabels(String origin, String owner) {
        if (owner.equals(origin)) {
            return List.of();
        }
        if (!owner.endsWith("." + origin)) {
            return null;
        }
        String relative = owner.substring(0, owner.length() - origin.length() - 1);
        if (relative.isEmpty()) {
            return List.of();
        }
        List<String> labels = new ArrayList<>();
        int start = 0;
        for (int i = 0; i <= relative.length(); i++) {
            if (i == relative.length() || relative.charAt(i) == '.') {
                String label = relative.substring(start, i);
                if (label.isEmpty() || label.length() > 63) {
                    return null;
                }
                if (label.indexOf('*') >= 0 && !label.equals("*")) {
                    return null;
                }
                labels.add(label);
                start = i + 1;
            }
        }
        return List.copyOf(labels);
    }

    /** 按标签正序拆分域名；空串返回空数组。 */
    static String[] splitLabels(String name) {
        if (name == null || name.isEmpty()) {
            return new String[0];
        }
        int count = 1;
        for (int i = 0; i < name.length(); i++) {
            if (name.charAt(i) == '.') {
                count++;
            }
        }
        String[] labels = new String[count];
        int index = 0;
        int start = 0;
        for (int i = 0; i <= name.length(); i++) {
            if (i == name.length() || name.charAt(i) == '.') {
                labels[index++] = name.substring(start, i);
                start = i + 1;
            }
        }
        return labels;
    }

    /** 查询结果：找到记录。 */
    public record Found(List<ZoneRecord> records) implements Lookup {
        public Found {
            records = records == null ? List.of() : List.copyOf(records);
        }
    }

    /** 查询结果：该名称是 CNAME，调用方需按需展开。 */
    public record Cname(ZoneRecord record) implements Lookup {
    }

    /** 查询结果：名称存在但没有该类型记录（NODATA）。 */
    public enum NoData implements Lookup {
        INSTANCE
    }

    /** 查询结果：名称不存在（NXDOMAIN）。 */
    public enum NxDomain implements Lookup {
        INSTANCE
    }

    /** 权威区内的查询结果。 */
    public sealed interface Lookup permits Found, Cname, NoData, NxDomain {
    }

    /** 域名树节点：构建期填充，发布后只读。 */
    private static final class NameNode {
        private final Map<String, NameNode> children = new HashMap<>();
        private boolean exists;
        private Map<RecordType, List<ZoneRecord>> records;
    }
}
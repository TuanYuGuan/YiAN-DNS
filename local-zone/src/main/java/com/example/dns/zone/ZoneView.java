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

import com.example.dns.api.DnsErrorCode;
import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.api.RecordType;
import com.example.dns.api.ResolvedRecord;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 单个视图（{@code default} 或某个网段目录）的不可变权威区集合。
 *
 * <p>视图内部用倒序后缀树定位「QNAME 属于哪个 zone」：查询 O(QNAME 标签数)，
 * 与区数量无关；随后交给 {@link ZoneData} 做名称/类型/通配符匹配，并在此层完成
 * 本地 CNAME 递归展开（最大 5 跳，含环路检测）。</p>
 *
 * <p>同一视图内同名 zone 以先加载者为准并告警；网段视图与 default 视图之间的
 * 「同名 zone 覆盖」由 {@link ZoneSnapshot} 处理，本类不感知。</p>
 */
public final class ZoneView {

    /** 本地 CNAME 最大展开跳数。 */
    public static final int MAX_CNAME_DEPTH = 5;

    private final String name;
    private final CidrBlock cidr;
    private final ZoneTree tree;
    private final List<ZoneData> zones;
    private final int zoneCount;
    private final int recordCount;

    private ZoneView(String name, CidrBlock cidr, ZoneTree tree, List<ZoneData> zones,
                     int zoneCount, int recordCount) {
        this.name = name;
        this.cidr = cidr;
        this.tree = tree;
        this.zones = zones == null ? List.of() : List.copyOf(zones);
        this.zoneCount = zoneCount;
        this.recordCount = recordCount;
    }

    /**
     * 构建视图。
     *
     * @param name      视图名（目录名）
     * @param cidr      网段；default 视图为 null
     * @param files     该目录下解析成功的 zone 文件
     * @param warnings  构建告警输出
     * @return 不可变视图
     */
    public static ZoneView build(String name, CidrBlock cidr,
                                 List<ParsedZoneFile> files, List<String> warnings) {
        ZoneTree tree = new ZoneTree();
        List<ZoneData> zoneData = new ArrayList<>();
        int zones = 0;
        int records = 0;
        if (files != null) {
            for (ParsedZoneFile file : files) {
                ZoneData data = ZoneData.build(file, warnings);
                if (data == null) {
                    continue;
                }
                if (tree.insert(data, warnings)) {
                    zones++;
                    records += data.recordCount();
                    zoneData.add(data);
                }
            }
        }
        return new ZoneView(name, cidr, tree, zoneData, zones, records);
    }

    /** 空视图（目录不存在/无有效 zone）。 */
    public static ZoneView empty(String name, CidrBlock cidr) {
        return new ZoneView(name, cidr, new ZoneTree(), List.of(), 0, 0);
    }

    /** 视图名（目录名）。 */
    public String name() {
        return name;
    }

    /** 网段；default 视图为 null。 */
    public CidrBlock cidr() {
        return cidr;
    }

    /** zone 数量。 */
    public int zoneCount() {
        return zoneCount;
    }

    /** 记录数量（去重后）。 */
    public int recordCount() {
        return recordCount;
    }

    /** 本视图内的全部权威区（按加载顺序，不可变）。 */
    public List<ZoneData> zones() {
        return zones;
    }

    /**
     * 定位 QNAME 所属的最深 zone。
     *
     * @param qname 已规范化 QNAME
     * @return 所属 zone；不属于本视图任何 zone 时返回 null
     */
    public ZoneData zoneFor(String qname) {
        return tree.findDeepest(qname);
    }

    /**
     * 生成权威应答：从已确定的 zone 开始，按需展开本地 CNAME。
     *
     * <p>展开规则：</p>
     * <ul>
     *   <li>QTYPE 为 CNAME/ANY 时不展开，直接返回 CNAME 记录；</li>
     *   <li>其它 QTYPE 命中 CNAME 时沿目标继续查询，最多 {@value #MAX_CNAME_DEPTH} 跳；</li>
     *   <li>目标落入本视图其它 zone 时继续展开；目标不在任何本地 zone 时返回 CNAME 链并停止；</li>
     *   <li>同一名称重复出现（环路）立即 SERVFAIL；超过最大跳数同样 SERVFAIL；</li>
     *   <li>第一跳 NXDOMAIN 返回 NXDOMAIN；链路中途目标不存在时返回已收集的 CNAME 链 + NXDOMAIN。</li>
     * </ul>
     *
     * <p>所有应答的 {@code authoritative} 均为 true（AA=1）。</p>
     *
     * @param first   第一跳所属 zone，不可为 null
     * @param request 原始查询
     * @return 权威应答
     */
    public DnsResponse resolve(ZoneData first, DnsRequest request) {
        Objects.requireNonNull(first, "first");
        String qname = request.normalizedQname();
        RecordType qtype = request.qtype();
        List<ResolvedRecord> answers = new ArrayList<>(4);
        List<String> visited = new ArrayList<>(MAX_CNAME_DEPTH + 1);
        ZoneData zone = first;
        String current = qname;
        int depth = 0;
        while (true) {
            if (visited.contains(current)) {
                return servfail(request.id());
            }
            visited.add(current);

            ZoneData.Lookup lookup = zone.lookup(current, qtype);
            if (lookup instanceof ZoneData.Cname cname) {
                if (depth >= MAX_CNAME_DEPTH) {
                    return servfail(request.id());
                }
                answers.add(toResolved(current, cname.record()));
                current = cname.record().value();
                depth++;
                zone = tree.findDeepest(current);
                if (zone == null) {
                    return noerror(request.id(), answers);
                }
                continue;
            }
            if (lookup instanceof ZoneData.Found found) {
                for (ZoneRecord record : found.records()) {
                    answers.add(toResolved(current, record));
                }
                return noerror(request.id(), answers);
            }
            if (lookup instanceof ZoneData.NoData) {
                return noerror(request.id(), answers);
            }
            // NXDOMAIN
            return answers.isEmpty() ? nxdomain(request.id()) : nxdomain(request.id(), answers);
        }
    }

    private static ResolvedRecord toResolved(String owner, ZoneRecord record) {
        return new ResolvedRecord(owner, record.type(), record.ttl(), record.value());
    }

    private static DnsResponse noerror(String requestId, List<ResolvedRecord> answers) {
        return new DnsResponse(requestId, DnsErrorCode.NOERROR, answers, false, null, 0, true);
    }

    private static DnsResponse nxdomain(String requestId) {
        return new DnsResponse(requestId, DnsErrorCode.NXDOMAIN, List.of(), false, null, 0, true);
    }

    private static DnsResponse nxdomain(String requestId, List<ResolvedRecord> answers) {
        return new DnsResponse(requestId, DnsErrorCode.NXDOMAIN, answers, false, null, 0, true);
    }

    private static DnsResponse servfail(String requestId) {
        return new DnsResponse(requestId, DnsErrorCode.SERVFAIL, List.of(), false, null, 0, true);
    }

    /**
     * 视图内的倒序后缀树：节点在 zone origin 处携带 {@link ZoneData}。
     * 查询时按 QNAME 标签倒序下降并记录最后一个 zone，天然实现「最深 origin 优先」。
     */
    private static final class ZoneTree {

        private final Node root = new Node();

        /** @return 是否新增（false 表示重复 origin，已保留旧区） */
        private boolean insert(ZoneData data, List<String> warnings) {
            String[] labels = ZoneData.splitLabels(data.origin());
            if (labels.length == 0) {
                warnings.add("不支持根 zone，已跳过");
                return false;
            }
            Node node = root;
            for (int i = labels.length - 1; i >= 0; i--) {
                node = node.children.computeIfAbsent(labels[i], key -> new Node());
            }
            if (node.data != null) {
                warnings.add("同一视图内重复 zone，保留先加载者: " + data.origin());
                return false;
            }
            node.data = data;
            return true;
        }

        private ZoneData findDeepest(String qname) {
            String[] labels = ZoneData.splitLabels(qname);
            Node node = root;
            ZoneData best = null;
            for (int i = labels.length - 1; i >= 0; i--) {
                node = node.children.get(labels[i]);
                if (node == null) {
                    break;
                }
                if (node.data != null) {
                    best = node.data;
                }
            }
            return best;
        }

        private static final class Node {
            private final Map<String, Node> children = new HashMap<>();
            private ZoneData data;
        }
    }
}
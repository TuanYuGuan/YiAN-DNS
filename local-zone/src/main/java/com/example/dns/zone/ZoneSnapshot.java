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

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;

import java.util.List;
import java.util.Optional;

/**
 * 一次加载完成后的不可变全局快照：default 视图 + 全部网段视图 + LPM 索引。
 *
 * <p>查询路径：客户端 IP → LPM 选中最长前缀网段视图 → 在该视图内定位 QNAME 所属 zone；
 * 若该视图没有该 zone，则回退 default 视图的<b>同名 zone 之外的</b>区。
 * 一旦网段视图存在该 zone，即完全覆盖 default 的同名 zone（不合并记录）。</p>
 *
 * <p>与 Split DNS 无关：这里只决定「用哪个目录的 zone」，不决定「用哪个上游」。</p>
 */
public final class ZoneSnapshot {

    private static final ZoneSnapshot EMPTY = new ZoneSnapshot(
            ZoneView.empty(ViewDirectoryName.DEFAULT, null), List.of(), 0, 0, 0);

    private final ZoneView defaultView;
    private final List<ZoneView> networkViews;
    private final List<ZoneView> allViews;
    private final ViewTree viewTree;
    private final int zoneCount;
    private final int recordCount;
    private final long loadedAtEpochMs;

    /**
     * @param defaultView   default 视图，不可为 null
     * @param networkViews  网段视图（可含无 CIDR 的防御项，构建时忽略）
     * @param zoneCount     全部视图的 zone 总数
     * @param recordCount   全部视图的去重记录总数
     * @param loadedAtEpochMs 加载完成时间（毫秒）
     */
    public ZoneSnapshot(ZoneView defaultView, List<ZoneView> networkViews,
                        int zoneCount, int recordCount, long loadedAtEpochMs) {
        this.defaultView = defaultView;
        this.networkViews = networkViews == null ? List.of() : List.copyOf(networkViews);
        java.util.List<ZoneView> views = new java.util.ArrayList<>(this.networkViews.size() + 1);
        views.add(defaultView);
        views.addAll(this.networkViews);
        this.allViews = List.copyOf(views);
        this.viewTree = ViewTree.build(this.networkViews);
        this.zoneCount = zoneCount;
        this.recordCount = recordCount;
        this.loadedAtEpochMs = loadedAtEpochMs;
    }

    /** 空快照：未启用/目录不存在时使用。 */
    public static ZoneSnapshot empty() {
        return EMPTY;
    }

    /**
     * 尝试用本地权威区回答查询。
     *
     * @param request 查询请求
     * @return 命中的权威应答；不属于任何本地 zone 时返回 empty
     */
    public Optional<DnsResponse> resolve(DnsRequest request) {
        if (zoneCount == 0) {
            return Optional.empty();
        }
        String qname = request.normalizedQname();
        ZoneView preferred = viewTree.lookup(request.clientAddress());
        ZoneView view = preferred != null ? preferred : defaultView;

        ZoneData zone = view.zoneFor(qname);
        if (zone == null && view != defaultView) {
            // 网段视图没有该 zone：回退 default 的该 zone
            view = defaultView;
            zone = defaultView.zoneFor(qname);
        }
        if (zone == null) {
            return Optional.empty();
        }
        return Optional.of(view.resolve(zone, request));
    }

    /** default 视图。 */
    public ZoneView defaultView() {
        return defaultView;
    }

    /** 网段视图列表（不可变）。 */
    public List<ZoneView> networkViews() {
        return networkViews;
    }

    /** 全部视图（default 在前，其后为网段视图；不可变）。供管理面状态查询使用。 */
    public List<ZoneView> allViews() {
        return allViews;
    }

    /** 视图总数（含 default）。 */
    public int viewCount() {
        return networkViews.size() + 1;
    }

    /** zone 总数。 */
    public int zoneCount() {
        return zoneCount;
    }

    /** 去重记录总数。 */
    public int recordCount() {
        return recordCount;
    }

    /** 加载完成时间（epoch 毫秒）。 */
    public long loadedAtEpochMs() {
        return loadedAtEpochMs;
    }
}
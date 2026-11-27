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

import java.nio.file.Path;

/**
 * 本地 Zone 生命周期管理器：负责扫描目录、解析 BIND 文件、构建不可变快照并原子替换。
 *
 * <p>线程模型：{@link #snapshot()} 返回的 {@link ZoneSnapshot} 是完全不可变对象，经
 * {@code volatile} 字段发布；查询路径只做一次 volatile 读，<b>不加锁、不阻塞</b>。
 * 重载由启动线程或 {@code dns-zone-watcher} 单写者执行，构建失败时保留旧快照继续服务。</p>
 *
 * <p>与 Split DNS 严格解耦：本接口只按「客户端 IP → 网段目录」选择视图，
 * 从不参与「域名 → 上游」的调度决策。</p>
 */
public interface ZoneManager extends AutoCloseable {

    /**
     * 重新扫描 {@code data/zones} 并构建快照。
     *
     * <p>解析单个文件失败不会中断整体加载；新快照构建成功后一次性替换旧快照，
     * 构建过程异常时保留旧快照。</p>
     */
    void reload();

    /**
     * 当前生效的不可变快照；从未加载成功时返回 {@link ZoneSnapshot#empty()}。
     *
     * @return 非 null 快照
     */
    ZoneSnapshot snapshot();

    /** Zone 数据根目录（{@code <dataDir>/zones}）。 */
    Path zonesDirectory();

    /** 目录热更新监听是否已启动。 */
    boolean watching();

    /**
     * 启动目录热更新监听；目录不存在时只记录日志，不启动线程。
     * 重复调用幂等。
     */
    void startWatching();

    /** 停止监听并释放后台线程；可重复调用。 */
    @Override
    void close();
}
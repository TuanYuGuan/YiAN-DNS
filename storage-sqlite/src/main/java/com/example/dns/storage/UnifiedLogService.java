/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import java.sql.SQLException;
import java.util.List;

/**
 * 统一日志视图查询服务（REST 日志看板 ALL 模式专用，只读、无写入队列）。
 *
 * <p>聚合范围固定为 {@code error_logs + slow_logs} —— 两张受行数硬上限约束的
 * 高价值日志表；审计/运行日志不参与 ALL 聚合以规避四表 UNION 的性能雷区，
 * 前端需在需要时单独选择 {@code audit}/{@code runtime} 类型。</p>
 */
public final class UnifiedLogService {

    private final SqliteStorage storage;
    private final UnifiedLogDao dao;

    UnifiedLogService(SqliteStorage storage, UnifiedLogDao dao) {
        this.storage = storage;
        this.dao = dao;
    }

    /**
     * 分页查询统一视图（LIMIT/OFFSET 物理分页，SQL 层完成排序与截取）。
     *
     * @param query 时间范围 + 关键字 + limit/offset
     * @return 当前页统一行（error + slow 按时间倒序合并）
     * @throws SQLException 查询失败
     */
    public List<UnifiedLogRow> query(LogQuery query) throws SQLException {
        return storage.executeRead(connection -> dao.query(connection, query));
    }

    /**
     * 统计统一视图总行数（两个带时间窗 WHERE 的独立 COUNT 相加）。
     *
     * @param query 过滤条件（limit/offset 忽略；from 必须携带，禁止无条件全表 COUNT）
     * @return error + slow 合计行数
     * @throws SQLException 查询失败
     */
    public long count(LogQuery query) throws SQLException {
        return storage.executeRead(connection -> dao.count(connection, query));
    }
}
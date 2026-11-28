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

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * 统一日志视图 DAO：{@code error_logs} 与 {@code slow_logs} 两表的
 * ALL 混合分页查询（性能雷区规避版）。
 *
     * <p>设计口径：
     * <ul>
     *   <li><b>只聚合两张最重要的表</b>——审计/运行日志无行数上限、混入四表
     *       {@code UNION ALL ORDER BY} 会让 SQLite 全表物化后排序；error/slow 受
     *       {@code 20k/50k} 行硬上限约束，双分支归并代价天然有界；</li>
     *   <li><b>真·数据库物理分页</b>——外层 {@code ORDER BY ... LIMIT ? OFFSET ?}
     *       在 SQL 层完成，两个分支各自命中 {@code idx_*_logs_timestamp} 索引，
     *       绝不查出全部数据回内存截取；</li>
     *   <li><b>过滤口径与单表 DAO 完全一致</b>——WHERE/绑定直接复用
     *       {@link ErrorLogDao} 与 {@link SlowLogDao} 的包内构造方法，避免两处漂移；</li>
     *   <li><b>排序全确定</b>——时间列之后追加 {@code log_type/message/domain}
     *       决胜列：复合排序键在跨页读取时完全确定，翻页不重复、不丢行。</li>
     * </ul>
 * COUNT 采用两个独立子查询相加（每个分支各自走时间索引范围计数），
 * 调用方（REST 层）必须携带 from 时间窗，禁止无条件全表统计。</p>
 */
public final class UnifiedLogDao {

    /**
     * 统一分页查询 SQL：error 分支补齐 SLOW 专属列（空串占位），
     * slow 分支补齐 ERROR 专属列，外层排序 + LIMIT/OFFSET 物理分页。
     */
    private static String selectSql(LogQuery query) {
        return "SELECT 'ERROR' AS log_type, timestamp, level, exception_class, message,"
                + " '' AS client_ip, '' AS domain, '' AS query_type, 0 AS elapsed_ms"
                + " FROM error_logs" + ErrorLogDao.whereClause(query)
                + " UNION ALL"
                + " SELECT 'SLOW', timestamp, '', '', '', client_ip, domain, type, elapsed_ms"
                + " FROM slow_logs" + SlowLogDao.whereClause(query)
                + " ORDER BY timestamp DESC, log_type ASC, message ASC, domain ASC"
                + " LIMIT ? OFFSET ?";
    }

    UnifiedLogDao() {
    }

    /**
     * 分页查询统一日志视图（时间降序，最新在前）。
     *
     * @param connection 只读连接
     * @param query      时间范围 + 关键字 + limit/offset；关键字在 error 分支匹配
     *                   等级/异常类/消息，在 slow 分支匹配 IP/域名/类型
     * @return 当前页统一行
     * @throws SQLException 查询失败
     */
    public List<UnifiedLogRow> query(Connection connection, LogQuery query) throws SQLException {
        List<UnifiedLogRow> result = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(selectSql(query))) {
            int index = ErrorLogDao.bindWhere(ps, query, 1);
            index = SlowLogDao.bindWhere(ps, query, index);
            ps.setInt(index++, query.limit());
            ps.setInt(index, query.offset());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(new UnifiedLogRow(rs.getString(1), rs.getLong(2),
                            rs.getString(3), rs.getString(4), rs.getString(5),
                            rs.getString(6), rs.getString(7), rs.getString(8), rs.getLong(9)));
                }
            }
        }
        return result;
    }

    /**
     * 统计统一视图总行数（分页 total）。
     *
     * <p>两个 {@code COUNT(*)} 子查询独立执行后相加，分支均携带与查询相同的
     * WHERE 条件；调用方保证 from 时间窗存在，防止无条件全表 COUNT 阻塞。</p>
     *
     * @param connection 只读连接
     * @param query      过滤条件（limit/offset 忽略）
     * @return error + slow 合计行数
     * @throws SQLException 查询失败
     */
    public long count(Connection connection, LogQuery query) throws SQLException {
        String sql = "SELECT (SELECT COUNT(*) FROM error_logs" + ErrorLogDao.whereClause(query)
                + ") + (SELECT COUNT(*) FROM slow_logs" + SlowLogDao.whereClause(query) + ")";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            int index = ErrorLogDao.bindWhere(ps, query, 1);
            SlowLogDao.bindWhere(ps, query, index);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 0L;
            }
        }
    }
}
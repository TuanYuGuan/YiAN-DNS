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

package com.example.dns.storage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.concurrent.locks.ReentrantLock;

/**
 * SQLite 连接管理与 schema 生命周期（单文件库，默认 {@code <dataDir>/yiandns.db}）。
 * <p>
 * 设计与雷区规避：
 * <ul>
 *   <li><b>WAL 模式</b>：连接初始化即执行 {@code PRAGMA journal_mode=WAL}，
 *       提升读写并发；{@code busy_timeout=5000} 兜底瞬时 {@code SQLITE_BUSY}；</li>
 *   <li><b>增量空间回收</b>：新库直接 {@code auto_vacuum=INCREMENTAL}；
 *       旧库若为 {@code auto_vacuum=NONE} 会先改属性并执行一次 {@code VACUUM} 使其生效，
 *       之后清理任务可用 {@code PRAGMA incremental_vacuum}；</li>
 *   <li><b>写并发保护</b>：JDBC {@link Connection} 非线程安全，且 SQLite 同库写互斥，
 *       所有数据库访问统一经过一把 {@link ReentrantLock}；写操作在锁内包一层事务
 *       （{@code autoCommit=false} → 提交，异常回滚）；</li>
 *   <li><b>自动建表</b>：构造时以 {@code CREATE TABLE IF NOT EXISTS} 建立
 *       statistics / query_logs / audit_logs 三张表及时间戳索引，无需外部 SQL 脚本。</li>
 * </ul>
 * 本类不负责 DNS 查询热路径——调用方必须是后台刷盘线程／管理面线程。
 */
public final class SqliteStorage implements AutoCloseable {

    /** 统计聚合表：metric_name 唯一，UPSERT 覆盖，updated_at 供清理。 */
    static final String DDL_STATISTICS = """
            CREATE TABLE IF NOT EXISTS statistics (
                metric_name TEXT PRIMARY KEY,
                metric_value REAL NOT NULL,
                updated_at INTEGER NOT NULL
            )""";

    /** 解析日志表：timestamp 为 epoch 毫秒，冗余列支持重启回填完整重建条目。 */
    static final String DDL_QUERY_LOGS = """
            CREATE TABLE IF NOT EXISTS query_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                client_ip TEXT NOT NULL,
                domain TEXT NOT NULL,
                type TEXT NOT NULL,
                rcode TEXT NOT NULL,
                elapsed_ms INTEGER NOT NULL,
                matched_rule TEXT NOT NULL DEFAULT '',
                blocked INTEGER NOT NULL DEFAULT 0,
                cached INTEGER NOT NULL DEFAULT 0,
                upstream TEXT NOT NULL DEFAULT '',
                protocol TEXT NOT NULL DEFAULT '',
                answers TEXT NOT NULL DEFAULT '',
                cause_type TEXT NOT NULL DEFAULT ''
            )""";

    /**
     * 操作日志表：记录谁在什么时间、从哪里修改了什么配置/登录行为。
     * {@code prev_hash} 为等保二级审计防删改哈希链字段（旧库由 ensureColumn 幂等补列；
     * 旧记录保持 NULL，不参与链校验，首条链记录的前驱为固定 GENESIS）。
     */
    static final String DDL_AUDIT_LOGS = """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                username TEXT NOT NULL,
                client_ip TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                details TEXT NOT NULL DEFAULT '',
                prev_hash TEXT,
                hash TEXT
            )""";

    /**
     * 审计哈希链锚点（单行表）：first_id/first_hash 固定当前可校验链的起点，
     * last_hash 固定链尾哈希。用于检测「修改/删除任意一条记录」（含尾条删除）与
     * 保留期正常裁剪后的链起点迁移；仅在 compliance.level2Enabled=true 时更新。
     */
    static final String DDL_AUDIT_CHAIN_STATE = """
            CREATE TABLE IF NOT EXISTS audit_chain_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                first_id INTEGER NOT NULL DEFAULT 0,
                first_hash TEXT NOT NULL DEFAULT '',
                last_hash TEXT NOT NULL DEFAULT ''
            )""";

    /** 错误日志表：系统异常、上游连接失败、解析报错等。 */
    static final String DDL_ERROR_LOGS = """
            CREATE TABLE IF NOT EXISTS error_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                level TEXT NOT NULL,
                exception_class TEXT NOT NULL DEFAULT '',
                message TEXT NOT NULL
            )""";

    /** 运行日志表：服务启动/停止、网络监听状态、热更新触发等。 */
    static final String DDL_RUNTIME_LOGS = """
            CREATE TABLE IF NOT EXISTS runtime_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                message TEXT NOT NULL DEFAULT ''
            )""";

    /** 慢日志表：只存域名/类型/耗时/时间/客户端 IP 五个核心字段。 */
    static final String DDL_SLOW_LOGS = """
            CREATE TABLE IF NOT EXISTS slow_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                client_ip TEXT NOT NULL DEFAULT '',
                domain TEXT NOT NULL,
                type TEXT NOT NULL,
                elapsed_ms INTEGER NOT NULL
            )""";

    /** AI 疑似 DGA 威胁日志表（观察模式）：域名 + 客户端 + 模型恶意概率，绝不拦截。 */
    static final String DDL_AI_DGA_LOGS = """
            CREATE TABLE IF NOT EXISTS ai_dga_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                client_ip TEXT NOT NULL DEFAULT '',
                domain TEXT NOT NULL,
                sld TEXT NOT NULL DEFAULT '',
                probability REAL NOT NULL
            )""";

    /**
     * 滑动窗口聚合「分钟桶」物化表：把 Top5 聚合从「扫明细」降为「SUM 桶」的时间积分。
     * 主键 (sld_type, sld, minute_ts) 保证实时 UPSERT 幂等累加；sld_type 区分 domain/ip。
     */
    static final String DDL_SLD_MINUTE = """
            CREATE TABLE IF NOT EXISTS sld_minute (
                sld_type TEXT NOT NULL,
                sld TEXT NOT NULL,
                minute_ts INTEGER NOT NULL,
                cnt INTEGER NOT NULL,
                PRIMARY KEY (sld_type, sld, minute_ts)
            )""";

    /**
     * 流量看板「客户端 IP × 小时」物化桶：把首页「请求客户端 IP Top5」从
     * 24h 扫 query_logs 明细降为 SUM 小时桶（时间积分）。IP 基数大，故用小时粒度。
     */
    static final String DDL_QLOG_HOUR = """
            CREATE TABLE IF NOT EXISTS qlog_hour (
                sld_type TEXT NOT NULL,
                sld TEXT NOT NULL,
                hour_ts INTEGER NOT NULL,
                cnt INTEGER NOT NULL,
                PRIMARY KEY (sld_type, sld, hour_ts)
            )""";

    /**
     * MLP 预测特征层表：按墙钟自然小时封口的总解析次数。
     * hour_bucket = epoch 毫秒对齐整点值（nowMs / 3_600_000，本地/UTC 偏移可忽略的整小时对齐），
     * 每行都是一个"已完整封口"的小时——重启 seed、低谷期在线学习的唯一训练集来源。
     */
    static final String DDL_METRICS_HOURLY_TRAFFIC = """
            CREATE TABLE IF NOT EXISTS metrics_hourly_traffic (
                hour_bucket INTEGER PRIMARY KEY,
                query_count INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )""";

    /** MLP 预测结果落盘表：下一期前端画图的时序数据源。 */
    static final String DDL_METRICS_PREDICTION = """
            CREATE TABLE IF NOT EXISTS metrics_prediction (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                predicted_at_ms INTEGER NOT NULL,
                target_hour_bucket INTEGER NOT NULL,
                predicted_hourly_count INTEGER NOT NULL,
                warning INTEGER NOT NULL DEFAULT 0,
                confidence REAL NOT NULL,
                model_version TEXT NOT NULL DEFAULT ''
            )""";

    /**
     * 预测引擎元数据表（KV）：label_max（动态标尺）、last_calibration_time
     * （滚动校正/首次冻结时刻）、history_start_time（小时数据起点，重启续算冷启动）。
     * value 统一 REAL；重启恢复与 7 天校正窗口的唯一持久化事实源。
     */
    static final String DDL_PREDICTION_META = """
            CREATE TABLE IF NOT EXISTS prediction_meta (
                key TEXT PRIMARY KEY,
                value REAL NOT NULL,
                updated_at INTEGER NOT NULL
            )""";

    /**
     * 多用户体系账户表：username 唯一，password_hash 为 PBKDF2 哈希（绝不明文）。
     * must_change_password 为强制首次登录改密标志（默认管理员初始为 1）。
     */
    static final String DDL_SYS_USERS = """
            CREATE TABLE IF NOT EXISTS sys_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'VIEWER',
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                must_change_password INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                last_password_change INTEGER NOT NULL DEFAULT 0
            )""";

    /**
     * API Token 表：token_hash 为 Token 明文 SHA-256 哈希（唯一），明文绝不落库；
     * expires_at=0 表示永不过期，last_used_at=0 表示从未使用。
     */
    static final String DDL_SYS_TOKENS = """
            CREATE TABLE IF NOT EXISTS sys_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_name TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                expires_at INTEGER NOT NULL DEFAULT 0,
                last_used_at INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )""";

    /** 用户细粒度权限覆盖表：每用户每资源面一行（判定时未配置则回退角色默认）。 */
    static final String DDL_SYS_USER_PERMISSIONS = """
            CREATE TABLE IF NOT EXISTS sys_user_permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                resource TEXT NOT NULL,
                permission TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(user_id, resource)
            )""";

    private static final String[] DDL_INDEXES = {
            "CREATE INDEX IF NOT EXISTS idx_statistics_updated_at ON statistics(updated_at)",
            "CREATE INDEX IF NOT EXISTS idx_query_logs_timestamp ON query_logs(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_query_logs_domain ON query_logs(domain)",
            "CREATE INDEX IF NOT EXISTS idx_query_logs_client_ip ON query_logs(client_ip)",
            // AI 拦截研判：query_logs 的 cause_type 窗口筛选（AI_DGA_BLOCK）与
            // 时间排序走本复合索引——扫描代价只与拦截行数相关；
            // IF NOT EXISTS 对存量库幂等即刻生效
            "CREATE INDEX IF NOT EXISTS idx_query_logs_cause_ts"
                    + " ON query_logs(cause_type, timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_error_logs_timestamp ON error_logs(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_runtime_logs_timestamp ON runtime_logs(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_slow_logs_timestamp ON slow_logs(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_ai_dga_logs_timestamp ON ai_dga_logs(timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_ai_dga_logs_sld ON ai_dga_logs(sld)",
            "CREATE INDEX IF NOT EXISTS idx_ai_dga_logs_client_ip ON ai_dga_logs(client_ip)",
            // 分钟桶区间聚合：sld_type 等值 + minute_ts 范围扫描，配合 GROUP BY sld 只读桶
            "CREATE INDEX IF NOT EXISTS idx_sld_minute_type_ts ON sld_minute(sld_type, minute_ts)",
            // 客户端 IP 小时桶区间聚合：type 等值 + hour_ts 范围扫描
            "CREATE INDEX IF NOT EXISTS idx_qlog_hour_type_ts ON qlog_hour(sld_type, hour_ts)",
            "CREATE INDEX IF NOT EXISTS idx_metrics_prediction_predicted_at ON metrics_prediction(predicted_at_ms)",
            "CREATE INDEX IF NOT EXISTS idx_metrics_prediction_target_hour ON metrics_prediction(target_hour_bucket)",
            // 用户 Token 按 user_id 聚合查询（列表/级联删除）
            "CREATE INDEX IF NOT EXISTS idx_sys_tokens_user ON sys_tokens(user_id)"
    };

    private final Path dbFile;
    private final Connection connection;
    private final ReentrantLock ioLock = new ReentrantLock();

    private SqliteStorage(Path dbFile, Connection connection) {
        this.dbFile = dbFile;
        this.connection = connection;
    }

    /**
     * 打开（或创建）数据库并完成 PRAGMA 调优与自动建表/建索引。
     *
     * @param dbFile 数据库文件路径（父目录不存在时自动创建）
     * @return 已就绪的存储实例；调用方负责 close()
     * @throws IOException  目录创建失败
     * @throws SQLException 连接、PRAGMA 或 DDL 失败（驱动缺失时同样在此抛出）
     */
    public static SqliteStorage open(Path dbFile) throws IOException, SQLException {
        Path parent = dbFile.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        boolean fresh = !Files.exists(dbFile);
        Connection conn = DriverManager.getConnection("jdbc:sqlite:" + dbFile.toAbsolutePath());
        SqliteStorage storage = new SqliteStorage(dbFile, conn);
        try {
            storage.initialize(fresh);
        } catch (SQLException | RuntimeException e) {
            try {
                conn.close();
            } catch (SQLException ignored) {
            }
            throw e;
        }
        return storage;
    }

    /** PRAGMA 序列 + 建表建索引；失败向上抛出由装配层降级处理。 */
    private void initialize(boolean fresh) throws SQLException {
        ioLock.lock();
        try (Statement st = connection.createStatement()) {
            st.execute("PRAGMA journal_mode=WAL");
            st.execute("PRAGMA busy_timeout=5000");
            st.execute("PRAGMA synchronous=NORMAL");
            if (!fresh) {
                int autoVacuum = currentAutoVacuum(st);
                if (autoVacuum != 2) {
                    // 已存在的旧库：改属性后必须 VACUUM 重建才生效（库此时通常很小）
                    st.execute("PRAGMA auto_vacuum=INCREMENTAL");
                    st.execute("VACUUM");
                }
            } else {
                st.execute("PRAGMA auto_vacuum=INCREMENTAL");
            }
            st.execute(DDL_STATISTICS);
            st.execute(DDL_QUERY_LOGS);
            st.execute(DDL_AUDIT_LOGS);
            st.execute(DDL_AUDIT_CHAIN_STATE);
            st.execute(DDL_ERROR_LOGS);
            st.execute(DDL_RUNTIME_LOGS);
            st.execute(DDL_SLOW_LOGS);
            st.execute(DDL_AI_DGA_LOGS);
            st.execute(DDL_SLD_MINUTE);
            st.execute(DDL_QLOG_HOUR);
            st.execute(DDL_METRICS_HOURLY_TRAFFIC);
            st.execute(DDL_METRICS_PREDICTION);
            st.execute(DDL_PREDICTION_META);
            // 多用户体系：账户表 + API Token 表
            st.execute(DDL_SYS_USERS);
            st.execute(DDL_SYS_TOKENS);
            st.execute(DDL_SYS_USER_PERMISSIONS);
            // 旧库 sys_users 缺 must_change_password 列时补列（DEFAULT 1）：
            // 旧版本迁移尚未设置该标记 → 默认视为需强制改密（需求 1.3）
            ensureColumn(st, "sys_users", "must_change_password",
                    "INTEGER NOT NULL DEFAULT 1");
            // 等保二级口令 90 天过期基准：旧库缺列时补列（默认 0 = 迁移前未知，
            // 不因时间为 0 立即过期；登录成功后按口令复杂度策略引导改密）
            ensureColumn(st, "sys_users", "last_password_change",
                    "INTEGER NOT NULL DEFAULT 0");
            // v1.1.0-Beta3 旧库迁移：audit_logs 缺少 client_ip 时补列（幂等）
            ensureColumn(st, "audit_logs", "client_ip", "TEXT NOT NULL DEFAULT ''");
            // P0-5 审计防删改：旧库 audit_logs 缺少 prev_hash/hash 时补列（幂等，旧行保持 NULL）
            ensureColumn(st, "audit_logs", "prev_hash", "TEXT");
            ensureColumn(st, "audit_logs", "hash", "TEXT");
            // 查询日志原因来源判别列 cause_type：旧库 query_logs 缺该列时补列（幂等）。
            // 上一发布轮只改了 DDL_QUERY_LOGS 建表定义，但 CREATE TABLE IF NOT EXISTS
            // 对已存在的旧库不生效，导致 QueryLogDao SELECT cause_type 抛
            // no such column → 看板 500「查询日志加载失败」。
            ensureColumn(st, "query_logs", "cause_type", "TEXT NOT NULL DEFAULT ''");
            // AI 疑似威胁 Top5 聚合：写入时预计算二级域名列 sld（旧库缺列时补列，新写入行才有值，
            // 历史行 sld='' 由聚合 SQL 的 sld<>'' 过滤掉，随保留期 7d 自然滚动淘汰）。
            ensureColumn(st, "ai_dga_logs", "sld", "TEXT NOT NULL DEFAULT ''");
            for (String index : DDL_INDEXES) {
                st.execute(index);
            }
        } finally {
            ioLock.unlock();
        }
    }

    /**
     * 幂等补列：读取 {@code PRAGMA table_info} 判断列是否存在，不存在才 ALTER。
     * 表名/列名均为内部常量，不接受外部输入。
     *
     * @param statement 已打开的语句句柄
     * @param table     表名
     * @param column    列名
     * @param definition 列定义（如 {@code TEXT NOT NULL DEFAULT ''}）
     * @throws SQLException PRAGMA 或 ALTER 失败
     */
    private static void ensureColumn(Statement statement, String table, String column,
                                     String definition) throws SQLException {
        boolean exists = false;
        try (ResultSet rs = statement.executeQuery("PRAGMA table_info(" + table + ")")) {
            while (rs.next()) {
                if (column.equalsIgnoreCase(rs.getString("name"))) {
                    exists = true;
                    break;
                }
            }
        }
        if (!exists) {
            statement.execute("ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition);
        }
    }

    private static int currentAutoVacuum(Statement st) throws SQLException {
        try (ResultSet rs = st.executeQuery("PRAGMA auto_vacuum")) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    /**
     * 写事务：锁内执行任务并提交；任务抛出任何异常即回滚并原样传播。
     *
     * @param task 持有已开启事务的连接的写操作
     * @param <T>  返回值类型
     * @return 任务返回值
     * @throws SQLException 连接/提交/回滚失败
     */
    public <T> T executeWrite(SqlTask<T> task) throws SQLException {
        ioLock.lock();
        try {
            connection.setAutoCommit(false);
            try {
                T result = task.apply(connection);
                connection.commit();
                return result;
            } catch (SQLException | RuntimeException e) {
                try {
                    connection.rollback();
                } catch (SQLException rollbackFailure) {
                    e.addSuppressed(rollbackFailure);
                }
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } finally {
            ioLock.unlock();
        }
    }

    /**
     * 只读访问：与写共用同一连接与锁（JDBC Connection 非线程安全；
     * 读发生在管理面/后台线程，频率低，串行无碍）。
     *
     * @param task 读查询
     * @param <T>  返回值类型
     * @return 任务返回值
     * @throws SQLException 查询失败
     */
    public <T> T executeRead(SqlTask<T> task) throws SQLException {
        ioLock.lock();
        try {
            return task.apply(connection);
        } finally {
            ioLock.unlock();
        }
    }

    /**
     * 空间回收：优先 {@code PRAGMA incremental_vacuum}（auto_vacuum=INCREMENTAL 生效时），
     * 无效时回退整库 {@code VACUUM}。清理任务每小时调用。
     *
     * @return 实际执行的回收方式描述（供日志）
     */
    public String vacuumOrIncremental() throws SQLException {
        ioLock.lock();
        try (Statement st = connection.createStatement()) {
            int autoVacuum = currentAutoVacuum(st);
            if (autoVacuum == 2) {
                st.execute("PRAGMA incremental_vacuum");
                return "incremental_vacuum";
            }
            st.execute("VACUUM");
            return "vacuum";
        } finally {
            ioLock.unlock();
        }
    }

    /** 数据库文件路径。 */
    public Path dbFile() {
        return dbFile;
    }

    /** 关闭连接（调用方须保证后台写线程已停止并向队列排空）。 */
    @Override
    public void close() {
        ioLock.lock();
        try {
            connection.close();
        } catch (SQLException ignored) {
        } finally {
            ioLock.unlock();
        }
    }

    /** 以连接为输入、可抛 SQLException 的任务函数。 */
    @FunctionalInterface
    public interface SqlTask<T> {
        T apply(Connection connection) throws SQLException;
    }
}
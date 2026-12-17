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

package com.example.dns.web.controller;

import com.example.dns.api.RecordType;
import com.example.dns.storage.AuditLogService;
import com.example.dns.web.auth.AuthService;
import com.example.dns.web.auth.Resource;
import com.example.dns.web.auth.SecurityAuditFilter;
import com.example.dns.web.dto.ApiError;
import com.example.dns.web.dto.ZoneCreateRequest;
import com.example.dns.web.dto.ZoneMoveRequest;
import com.example.dns.web.dto.ZoneRecordCreateRequest;
import com.example.dns.web.dto.ZoneRecordUpdateRequest;
import com.example.dns.web.dto.ZoneRecordsDto;
import com.example.dns.web.dto.ZoneStatusDto;
import com.example.dns.web.dto.ZoneUploadResultDto;
import com.example.dns.web.dto.ZoneViewCreateRequest;
import com.example.dns.web.dto.ZoneViewRenameRequest;
import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.web.http.MultipartParser;
import com.example.dns.web.http.ServiceBusyException;
import com.example.dns.web.zone.ViewDisplayNames;
import com.example.dns.web.zone.ZoneFileEditor;
import com.example.dns.zone.CidrBlock;
import com.example.dns.zone.ViewDirectoryName;
import com.example.dns.zone.ZoneData;
import com.example.dns.zone.ZoneManager;
import com.example.dns.zone.ZoneSnapshot;
import com.example.dns.zone.ZoneView;
import com.sun.net.httpserver.HttpExchange;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.TextParseException;

import java.io.IOException;
import java.io.InputStream;
import java.io.BufferedOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * 本地 Zone 管理接口（状态 / 上传 / 增删改）。
 *
 * <p>端点：</p>
 * <ul>
 *   <li>{@code GET  /api/v1/zones/status}</li>
 *   <li>{@code POST /api/v1/zones/upload?view=...}（multipart）</li>
 *   <li>{@code POST /api/v1/zones}（新建空区）</li>
 *   <li>{@code DELETE /api/v1/zones/{view}/{zoneName}}</li>
 *   <li>{@code GET  /api/v1/zones/{view}/{zoneName}/records}</li>
 *   <li>{@code POST /api/v1/zones/{view}/{zoneName}/records}</li>
 *   <li>{@code PUT  /api/v1/zones/{view}/{zoneName}/records}（修改记录 TTL/值）</li>
 *   <li>{@code DELETE /api/v1/zones/{view}/{zoneName}/records?name=&amp;type=}</li>
 *   <li>{@code PUT  /api/v1/zones/{view}/{zoneName}/move}（Zone 跨视图移动）</li>
 *   <li>{@code POST /api/v1/zones/views}（新建网段视图）</li>
     *   <li>{@code DELETE /api/v1/zones/views/{view}}（删除视图下所有 Zone）</li>
     *   <li>{@code GET /api/v1/zones/export/{view}/{zoneName}}（导出单 Zone .zone，只读）</li>
     *   <li>{@code GET /api/v1/zones/export/{view}}（导出该视图全部 Zone zip，只读）</li>
     *   <li>{@code GET /api/v1/zones/export}（导出全部视图 zip，只读；{@code ?view=} 与模板形式等价）</li>
     * </ul>
 *
 * <p><b>并发防护：</b>所有写操作（上传、新建/删除区、增删记录、建/删视图）共用
 * 一个 {@link ReentrantLock}，锁只覆盖文件 IO 与 {@link ZoneManager#reload()}；
 * 查询热路径不经过本 Controller，不加锁。文件写入一律由
 * {@link ZoneFileEditor#writeAtomically(Path, String)} 完成（tmp + ATOMIC_MOVE）。</p>
 */
public final class ZoneController {

    /** 单个 zone 文件上传上限：8 MiB。 */
    public static final int MAX_UPLOAD_BYTES = 8 * 1024 * 1024;
    private static final String ZONE_SUFFIX = ".zone";
    /** 操作系统单文件名上限（Windows/ext4 等）：255 字节。 */
    public static final int OS_MAX_FILE_NAME_BYTES = 255;
    /** Zone 写锁超时秒数：持锁线程磁盘 I/O 卡死时快速失败降级 503，防管理面假死。 */
    private static final long WRITE_LOCK_TIMEOUT_SECONDS = 3;
    /** zip 导出文件名时间戳段（本地时间）：{@code zones-<view|all>-<yyyyMMddHHmmss>.zip}。 */
    private static final DateTimeFormatter EXPORT_STAMP_FORMAT =
            DateTimeFormatter.ofPattern("yyyyMMddHHmmss");

    private final ZoneManager zoneManager;
    private final ReentrantLock writeLock;
    /** 审计 VIP 通道（可为 null：未启用 SQLite 持久化时跳过审计）。 */
    private final AuditLogService auditLog;
    /** 认证服务（用于从 Bearer 会话反解操作者用户名）；可为 null。 */
    private final AuthService auth;

    /**
     * @param zoneManager 本地 Zone 管理器；null 表示功能未启用，接口返回 503
     */
    public ZoneController(ZoneManager zoneManager) {
        this(zoneManager, new ReentrantLock());
    }

    /**
     * @param zoneManager 本地 Zone 管理器；null 表示功能未启用，接口返回 503
     * @param writeLock   Zone 文件写锁；与其他写方（如 {@link DdnsController}）共享同一把锁，
     *                    避免并发写同一个 .zone 文件
     */
    public ZoneController(ZoneManager zoneManager, ReentrantLock writeLock) {
        this(zoneManager, writeLock, null, null);
    }

    /**
     * 带审计注入的完整构造器。
     *
     * @param zoneManager 本地 Zone 管理器；null 表示功能未启用，接口返回 503
     * @param writeLock   Zone 文件写锁
     * @param auditLog    审计 VIP 通道；null 时跳过 ZONE_UPDATE 审计（未启用持久化）
     * @param auth        认证服务（反解 Bearer 会话用户名）；可为 null（回退记录 admin）
     */
    public ZoneController(ZoneManager zoneManager, ReentrantLock writeLock,
                          AuditLogService auditLog, AuthService auth) {
        this.zoneManager = zoneManager;
        this.writeLock = Objects.requireNonNull(writeLock, "writeLock");
        this.auditLog = auditLog;
        this.auth = auth;
    }

    /** 注册路由（Bearer 鉴权由 HttpRouter 统一处理）。 */
    public void register(HttpRouter router) {
        router.res("GET", "/api/v1/zones/status", Resource.ZONE, this::status);
        router.res("POST", "/api/v1/zones/upload", Resource.ZONE, this::upload);
        // 导出（只读）：GET 自动落 ZONE/READ，无权限由路由层统一 403。
        // 模板顺序关键：/zones/export/{...} 必须先于 /zones/{view}/{zoneName} 系列注册——
        // 模板列表按注册顺序扫描，置后会先命中 {view}/{zoneName} 占位段。
        router.resTemplate("GET", "/api/v1/zones/export/{view}/{zoneName}", Resource.ZONE,
                this::exportZone);
        router.resTemplate("GET", "/api/v1/zones/export/{view}", Resource.ZONE,
                this::exportViewZones);
        router.res("GET", "/api/v1/zones/export", Resource.ZONE, this::exportAllZones);
        router.res("POST", "/api/v1/zones", Resource.ZONE, this::createZone);
        router.res("POST", "/api/v1/zones/views", Resource.ZONE, this::createView);
        // 具体路径先注册，避免 /zones/{view}/{zoneName} 吞掉 /zones/views/{view}
        router.resTemplate("PUT", "/api/v1/zones/views/{view}/name", Resource.ZONE, this::renameView);
        router.resTemplate("DELETE", "/api/v1/zones/views/{view}", Resource.ZONE, this::deleteViewZones);
        router.resTemplate("GET", "/api/v1/zones/{view}/{zoneName}/records", Resource.ZONE, this::listRecords);
        router.resTemplate("POST", "/api/v1/zones/{view}/{zoneName}/records", Resource.ZONE, this::addRecord);
        router.resTemplate("PUT", "/api/v1/zones/{view}/{zoneName}/records", Resource.ZONE, this::updateRecord);
        router.resTemplate("DELETE", "/api/v1/zones/{view}/{zoneName}/records", Resource.ZONE, this::deleteRecord);
        router.resTemplate("PUT", "/api/v1/zones/{view}/{zoneName}/move", Resource.ZONE, this::moveZone);
        router.resTemplate("DELETE", "/api/v1/zones/{view}/{zoneName}", Resource.ZONE, this::deleteZone);
    }

    private void status(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        HttpRouter.respondJson(exchange, 200, buildStatus());
    }

    private void upload(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        String view;
        try {
            view = normalizeView(query.get("view"));
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_VIEW", e.getMessage());
            return;
        }
        MultipartParser.FilePart part;
        try {
            part = MultipartParser.parseFile(exchange.getRequestBody(),
                    exchange.getRequestHeaders().getFirst("Content-Type"),
                    MAX_UPLOAD_BYTES);
        } catch (MultipartParser.PayloadTooLargeException e) {
            respondError(exchange, 413, "PAYLOAD_TOO_LARGE", e.getMessage());
            return;
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_UPLOAD", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 500, "UPLOAD_FAILED", ioFailure("读取上传内容", e));
            return;
        }

        String fileName;
        try {
            fileName = safeFileName(part.filename());
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_FILENAME", e.getMessage());
            return;
        }

        Path root = zonesRoot();
        Path directory = root.resolve(view).normalize();
        Path target = directory.resolve(fileName).normalize();
        if (!directory.startsWith(root) || !target.startsWith(directory)) {
            respondError(exchange, 400, "INVALID_PATH", "目标路径越界");
            return;
        }
        Path temp = directory.resolve(fileName + ".upload-" + UUID.randomUUID() + ".tmp");
        try {
            withWriteLock(() -> {
                Files.createDirectories(directory);
                Files.write(temp, part.content());
                moveAtomically(temp, target);
                zoneManager.reload();
                return null;
            });
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
            return;
        } catch (IOException e) {
            try {
                Files.deleteIfExists(temp);
            } catch (IOException ignored) {
            }
            respondError(exchange, 500, "UPLOAD_FAILED", ioFailure("写入 Zone 文件", e));
            return;
        }
        HttpRouter.respondJson(exchange, 200,
                new ZoneUploadResultDto(true, view, fileName, buildStatus()));
        // 等保审计：Zone 文件导入是全量覆盖写，必须留痕
        audit(exchange, view + "/" + fileName,
                "Zone: " + fileName + ", Action: upload, View: " + view);
    }

    // ==================== Zone 导出（只读） ====================

    /**
     * 导出单个 Zone：{@code GET /api/v1/zones/export/{view}/{zoneName}} → {@code <zoneName>.zone} 原始字节。
     *
     * <p><b>只读红线：</b>直接透读磁盘原文件——不写文件、不加写锁、不 {@code reload()}、不改快照；
     * view/zoneName 走与导入完全相同的校验链（{@link #normalizeView} +
     * {@link ZoneFileEditor#normalizeZoneName} + {@link #zoneFile} 白名单规范化），目录穿越在进入
     * handler 前即被路由/校验拒绝，绝不把外部参数拼接成路径。</p>
     *
     * <p><b>格式一致性（金标准）：</b>导入端落盘的是 multipart 原始字节，本端点导出磁盘原始字节，
     * 二者对同一文件互为恒等——导出的 {@code .zone} 可直接经
     * {@code POST /api/v1/zones/upload} 无损回读还原（不做任何再序列化，避免格式漂移）。</p>
     *
     * <p><b>流式（审核④）：</b>{@code sendResponseHeaders(200, 0)} chunked 输出而非
     * {@code Files.size} 预置 Content-Length——导出全程无并发写防护（只读不占锁），若表头声明长度后
     * 文件被写方修改会造成失配，chunked 从根上规避；{@code transferTo} 分块拷贝，大 Zone 不整读驻内存。</p>
     */
    private void exportZone(HttpExchange exchange, Map<String, String> params) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        String view;
        String zoneName;
        Path file;
        try {
            view = normalizeView(params.get("view"));
            zoneName = ZoneFileEditor.normalizeZoneName(params.get("zoneName"));
            if (zoneName.length() + ZONE_SUFFIX.length() > OS_MAX_FILE_NAME_BYTES) {
                throw new IllegalArgumentException("Zone 名称过长");
            }
            file = zoneFile(view, zoneName);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_ZONE", e.getMessage());
            return;
        }
        if (!Files.isRegularFile(file)) {
            respondError(exchange, 404, "ZONE_NOT_FOUND", "Zone 不存在: " + zoneName);
            return;
        }
        // 等保审计：先记录敏感读取意图（导出中途 IO 失败也已留痕），再流式写体
        auditExport(exchange, view + "/" + zoneName, "Zone: " + zoneName
                + ", Action: export, View: " + view + ", Scope: single");
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        exchange.getResponseHeaders().set("Content-Disposition",
                "attachment; filename=\"" + zoneName + ZONE_SUFFIX + "\"");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        try {
            exchange.sendResponseHeaders(200, 0);          // chunked：无长度失配窗口
            try (InputStream in = Files.newInputStream(file);
                 OutputStream out = exchange.getResponseBody()) {
                in.transferTo(out);                        // 流式：不整读 Zone 进内存
            }
        } catch (IOException e) {
            // 响应头已发出无法再改状态码：截断流即失败信号；
            // 绝不把异常抛回 dispatch 触发 500 兜底重复发头
            System.err.println("[WARN] Zone 导出流式输出失败: " + view + "/" + zoneName);
        }
    }

    /**
     * 导出指定视图全部 Zone：{@code GET /api/v1/zones/export/{view}} →
     * {@code zones-<view>-<yyyyMMddHHmmss>.zip}。
     *
     * <p><b>双写法语义（审核②③）：</b>本模板形式与 {@code GET /api/v1/zones/export?view=<view>}
     * 的 query 形式<b>语义完全一致</b>——都表示“按该视图导出全部 Zone”，内部共用
     * {@link #exportScopedZip(String)}；query 形式只是精确路由
     * {@code /api/v1/zones/export} 上 {@code view} 参数非空时的取值过滤入口，
     * 两种写法结果一致（zip 时间戳除外），由 {@code ZoneExportTest.exportQuery形式与模板形式结果一致} 锁定，
     * 勿在后续维护中给两者分叉出不同行为。</p>
     */
    private void exportViewZones(HttpExchange exchange, Map<String, String> params) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        String view;
        try {
            view = normalizeView(params.get("view"));
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_VIEW", e.getMessage());
            return;
        }
        exportScopedZip(exchange, view);
    }

    /**
     * 导出全部视图：{@code GET /api/v1/zones/export} → {@code zones-all-<yyyyMMddHHmmss>.zip}；
     * 带非空 {@code ?view=} 时与 {@link #exportViewZones} 等价（双写法说明见其 Javadoc）。
     */
    private void exportAllZones(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        String view = null;
        try {
            String raw = query.get("view");
            if (raw != null && !raw.isBlank()) {
                view = normalizeView(raw);
            }
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_VIEW", e.getMessage());
            return;
        }
        exportScopedZip(exchange, view);
    }

    /**
     * 流式打包 zip：{@code onlyView==null} 打包全部合法视图，否则仅打包该视图。
     * 条目固定两层 {@code <view>/<zoneName>.zone}，与磁盘 {@code data/zones/} 布局同构——
     * 整包解压回 zones 根目录即原样还原，任一文件也可直接走 {@code upload} 导入。
     *
     * <p><b>安全与只读：</b>目录枚举白名单仅收录 {@code default} 与 {@code ViewDirectoryName.parse}
     * 可解析的 v4_/v6_ 目录（杂目录、软链目录不进包）；条目名 100% 由磁盘路径拼接，不含任何
     * 用户输入（无目录穿越面）；全程仅 {@code Files.newInputStream}——不写盘、不加写锁、
     * 不 {@code reload()}、不改快照。文件清单驻留内存的只有路径（数量有限），内容逐条目
     * 8 KiB 缓冲刷进响应流（chunked），整包不驻留内存。</p>
     *
     * @param onlyView 限定视图（{@code normalizeView} 已校验）；null 表示全部合法视图
     */
    private void exportScopedZip(HttpExchange exchange, String onlyView) throws IOException {
        Path root = zonesRoot();
        List<Path> viewDirs = new ArrayList<>();
        // zones 根目录缺失（从未导入过 Zone 的部署，.128 实测暴露）：按“无可导出视图”处理——
        // 全量导出返回 200 空 zip；指定视图走下方统一 404 VIEW_NOT_FOUND 分支。
        // 目录缺失不是 IO 故障，绝不因缺目录 500 EXPORT_FAILED。
        if (Files.isDirectory(root)) {
            try (Stream<Path> stream = Files.list(root)) {
                stream.filter(Files::isDirectory)
                        .map(path -> path.getFileName().toString())
                        .filter(name -> ViewDirectoryName.DEFAULT.equalsIgnoreCase(name)
                                || ViewDirectoryName.parse(name) != null)
                        .filter(name -> onlyView == null || name.equalsIgnoreCase(onlyView))
                        .sorted()
                        .map(root::resolve)
                        .forEach(viewDirs::add);
            } catch (IOException e) {
                respondError(exchange, 500, "EXPORT_FAILED", ioFailure("读取视图目录", e));
                return;
            }
        }
        if (onlyView != null && viewDirs.isEmpty()) {
            respondError(exchange, 404, "VIEW_NOT_FOUND", "视图不存在: " + onlyView);
            return;
        }
        record Entry(String name, Path file) {
        }
        List<Entry> entries = new ArrayList<>();
        for (Path dir : viewDirs) {
            String viewName = dir.getFileName().toString();
            try (Stream<Path> files = Files.list(dir)) {
                files.filter(Files::isRegularFile)
                        .filter(p -> p.getFileName().toString()
                                .toLowerCase(Locale.ROOT).endsWith(ZONE_SUFFIX))
                        .sorted()
                        .forEach(p -> entries.add(
                                new Entry(viewName + "/" + p.getFileName().toString(), p)));
            } catch (IOException e) {
                System.err.println("[WARN] 导出跳过视图目录: " + viewName);
            }
        }
        String scope = onlyView == null ? "ALL" : onlyView;
        String filename = (onlyView == null ? "zones-all" : "zones-" + onlyView)
                + "-" + LocalDateTime.now().format(EXPORT_STAMP_FORMAT) + ".zip";
        // 等保审计：批量导出是敏感数据读取，先记录操作人/范围/区数，再流式写包
        auditExport(exchange, scope, "Zone: *, Action: export, View: " + scope
                + ", Scope: " + (onlyView == null ? "all" : "view")
                + ", ZoneCount: " + entries.size());
        exchange.getResponseHeaders().set("Content-Type", "application/zip");
        exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + filename + "\"");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        try {
            exchange.sendResponseHeaders(200, 0);          // chunked：打包完成前长度未知
            try (OutputStream raw = exchange.getResponseBody();
                 BufferedOutputStream buffered = new BufferedOutputStream(raw, 8192);
                 ZipOutputStream zip = new ZipOutputStream(buffered, StandardCharsets.UTF_8)) {
                byte[] buffer = new byte[8192];
                for (Entry entry : entries) {
                    zip.putNextEntry(new ZipEntry(entry.name()));
                    try (InputStream in = Files.newInputStream(entry.file())) {
                        int n;
                        while ((n = in.read(buffer)) > 0) {   // 流式：单区不整读进内存
                            zip.write(buffer, 0, n);
                        }
                    } catch (IOException e) {
                        System.err.println("[WARN] 导出跳过条目: " + entry.name());
                    }
                    zip.closeEntry();
                }
            }   // ZipOutputStream 关闭时写中央目录并结束 chunked 响应
        } catch (IOException e) {
            System.err.println("[WARN] Zone zip 导出流式输出失败: " + scope);
        }
    }

    /**
     * ZONE_EXPORT 审计（区别于 ZONE_UPDATE：导出是只读敏感操作，单独 action 便于
     * 追溯“谁导走了 Zone 数据”）：{@code user=Bearer 反解用户名, clientIp=来源 IP,
     * target=视图或 view/zone, details=范围+区数}；时间戳由 {@code AuditLogService} 统一落。
     * 合规未启用（{@code auditLog==null}，未接 SQLite 持久化）自然跳过，口径与
     * {@link #audit} 一致；非阻塞 offer，绝不拖慢下载响应。
     */
    private void auditExport(HttpExchange exchange, String target, String details) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(resolveUsername(exchange), SecurityAuditFilter.clientIpOf(exchange),
                "ZONE_EXPORT", target, details);
    }

    private void createZone(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        ZoneCreateRequest request;
        try {
            request = readBody(exchange, ZoneCreateRequest.class);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_BODY", e.getMessage());
            return;
        }
        String view;
        String zoneName;
        String type;
        try {
            view = normalizeView(request.view());
            zoneName = ZoneFileEditor.normalizeZoneName(request.zoneName());
            type = normalizeZoneType(request.type());
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_ZONE", e.getMessage());
            return;
        }
        // 文件名总长度前置校验：normalizeZoneName 的 253 字符上限允许 zoneName
        // + ".zone" 达 258 字节，超过操作系统 255 字节文件名上限时会由底层 NIO 抛出
        // ENAMETOOLONG（FileSystemException 消息含服务器绝对路径）——必须在入参
        // 阶段拦截，既避免 500 又杜绝路径泄露（信息泄露红线）。
        if (zoneName.length() + ZONE_SUFFIX.length() > OS_MAX_FILE_NAME_BYTES) {
            respondError(exchange, 400, "INVALID_ZONE_NAME",
                    "Zone 名称过长，加上 .zone 后缀后超过文件系统限制");
            return;
        }
        try {
            // B2 守卫：REVERSE 区名必须 arpa 后缀且前缀段形制合法，杜绝建出恒 NXDOMAIN 的反向区；
            // 纯字符串校验，位于任何磁盘写入之前（等价「进锁前拒绝」，避免经写锁 catch 丢失专用错误码）。
            validateReverseZoneName(zoneName, type);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_REVERSE_ZONE", e.getMessage());
            return;
        }
        Path file = zoneFile(view, zoneName);
        try {
            boolean created = withWriteLock(() -> {
                if (Files.exists(file)) {
                    return false;
                }
                ZoneFileEditor.createEmpty(file, zoneName);
                zoneManager.reload();
                return true;
            });
            if (!created) {
                respondError(exchange, 409, "ZONE_EXISTS", "Zone 已存在: " + zoneName);
                return;
            }
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_ZONE", e.getMessage());
            return;
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 500, "ZONE_WRITE_FAILED", ioFailure("创建 Zone", e));
            return;
        }
        HttpRouter.respondJson(exchange, 200, Map.of(
                "ok", true, "zoneName", zoneName, "view", view, "type", type));
        // 等保审计：新建 Zone 留痕（此前 Zone 写操作在 audit_logs 无任何记录）
        audit(exchange, zoneName, "Zone: " + zoneName + ", Action: create, View: " + view);
    }

    private void deleteZone(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        String view;
        String zoneName;
        try {
            view = normalizeView(query.get("view"));
            zoneName = ZoneFileEditor.normalizeZoneName(query.get("zoneName"));
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_ZONE", e.getMessage());
            return;
        }
        Path file = zoneFile(view, zoneName);
        try {
            boolean deleted = withWriteLock(() -> {
                if (!Files.exists(file)) {
                    return false;
                }
                Files.delete(file);
                zoneManager.reload();
                return true;
            });
            if (!deleted) {
                respondError(exchange, 404, "ZONE_NOT_FOUND", "Zone 不存在: " + zoneName);
                return;
            }
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 500, "ZONE_DELETE_FAILED", ioFailure("删除 Zone", e));
            return;
        }
        HttpRouter.respondJson(exchange, 200, Map.of(
                "ok", true, "zoneName", zoneName, "view", view));
        audit(exchange, zoneName, "Zone: " + zoneName + ", Action: delete, View: " + view);
    }

    private void listRecords(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        String view;
        String zoneName;
        try {
            view = normalizeView(query.get("view"));
            zoneName = ZoneFileEditor.normalizeZoneName(query.get("zoneName"));
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_ZONE", e.getMessage());
            return;
        }
        Path file = zoneFile(view, zoneName);
        if (!Files.isRegularFile(file)) {
            respondError(exchange, 404, "ZONE_NOT_FOUND", "Zone 不存在: " + zoneName);
            return;
        }
        try {
            ZoneRecordsDto records = readRecords(file, zoneName, view);
            HttpRouter.respondJson(exchange, 200, records);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_ZONE", e.getMessage());
        } catch (IOException e) {
            respondError(exchange, 500, "ZONE_READ_FAILED", ioFailure("读取 Zone", e));
        }
    }

    private void addRecord(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        ZoneRecordCreateRequest request;
        try {
            request = readBody(exchange, ZoneRecordCreateRequest.class);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_BODY", e.getMessage());
            return;
        }
        String view;
        String zoneName;
        Name origin;
        Name owner;
        Path file;
        Record record;
        try {
            view = normalizeView(query.get("view"));
            zoneName = ZoneFileEditor.normalizeZoneName(query.get("zoneName"));
            origin = origin(zoneName);
            owner = ZoneFileEditor.toOwnerName(request.name(), origin);
            if ("MX".equalsIgnoreCase(request.type())) {
                // Controller 前置校验 MX 格式（Editor 内部仍会再次严格校验）
                ZoneFileEditor.validateMx(request.value());
            }
            file = zoneFile(view, zoneName);
            // C：缺省 TTL 继承本区 SOA Minimum（显式值优先；文件缺失时维持原语义）
            record = ZoneFileEditor.newRecord(owner, request.type(),
                    effectiveTtl(request.ttl(), file, origin), request.value(), origin);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_RECORD", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 400, "INVALID_RECORD", "记录名称非法: " + e.getMessage());
            return;
        }

        try {
            ZoneRecordsDto records = withWriteLock(() -> {
                if (!Files.isRegularFile(file)) {
                    throw new NoSuchElementException("Zone 不存在: " + zoneName);
                }
                ZoneFileEditor.add(file, origin, record);
                zoneManager.reload();
                return readRecords(file, zoneName, view);
            });
            HttpRouter.respondJson(exchange, 200, records);
            audit(exchange, zoneName, "Zone: " + zoneName + ", Action: addRecord, View: "
                    + view + ", Record: " + request.name() + " " + request.type());
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
        } catch (NoSuchElementException e) {
            respondError(exchange, 404, "ZONE_NOT_FOUND", e.getMessage());
        } catch (IllegalArgumentException e) {
            respondError(exchange, 409, "RECORD_CONFLICT", e.getMessage());
        } catch (IOException e) {
            respondError(exchange, 500, "RECORD_WRITE_FAILED", ioFailure("写入记录", e));
        }
    }

    private void deleteRecord(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        String view;
        String zoneName;
        Name origin;
        Name owner;
        RecordType type;
        String value;
        try {
            view = normalizeView(query.get("view"));
            zoneName = ZoneFileEditor.normalizeZoneName(query.get("zoneName"));
            origin = origin(zoneName);
            owner = ZoneFileEditor.toOwnerName(query.get("name"), origin);
            type = parseRecordType(query.get("type"));
            value = query.get("value");
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_RECORD", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 400, "INVALID_RECORD", "记录名称非法: " + e.getMessage());
            return;
        }
        if (type == RecordType.SOA || type == RecordType.NS) {
            respondError(exchange, 400, "PROTECTED_RECORD", "SOA/NS 为区骨架记录，不允许删除");
            return;
        }
        Path file = zoneFile(view, zoneName);
        try {
            ZoneRecordsDto records = withWriteLock(() -> {
                if (!Files.isRegularFile(file)) {
                    throw new NoSuchElementException("Zone 不存在: " + zoneName);
                }
                ZoneFileEditor.delete(file, origin, owner, type.code(), value);
                zoneManager.reload();
                return readRecords(file, zoneName, view);
            });
            HttpRouter.respondJson(exchange, 200, records);
            audit(exchange, zoneName, "Zone: " + zoneName + ", Action: deleteRecord, View: "
                    + view + ", Record: " + query.get("name") + " " + query.get("type"));
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
        } catch (NoSuchElementException e) {
            respondError(exchange, 404, "RECORD_NOT_FOUND", e.getMessage());
        } catch (IOException e) {
            respondError(exchange, 500, "RECORD_DELETE_FAILED", ioFailure("删除记录", e));
        }
    }

    /**
     * 修改单条记录：仅允许改 TTL 与值，name/type 只用于定位（SOA/NS 骨架禁改）。
     *
     * <p>锁内经 {@link ZoneFileEditor#updateRecord} 全量读取、原地替换、原子写回，
     * 随后 {@code zoneManager.reload()} 热更新快照；{@code previousValue} 用于多值
     * 同名同类型记录场景精确锁定被编辑条目，缺省时存在歧义会 409 拒绝。</p>
     */
    private void updateRecord(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        ZoneRecordUpdateRequest request;
        try {
            request = readBody(exchange, ZoneRecordUpdateRequest.class);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_BODY", e.getMessage());
            return;
        }
        String view;
        String zoneName;
        Name origin;
        Name owner;
        RecordType type;
        Record replacement;
        try {
            view = normalizeView(query.get("view"));
            zoneName = ZoneFileEditor.normalizeZoneName(query.get("zoneName"));
            origin = origin(zoneName);
            owner = ZoneFileEditor.toOwnerName(request.name(), origin);
            type = parseRecordType(request.type());
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_RECORD", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 400, "INVALID_RECORD", "记录名称非法: " + e.getMessage());
            return;
        }
        if (type == RecordType.SOA || type == RecordType.NS) {
            respondError(exchange, 400, "PROTECTED_RECORD", "SOA/NS 为区骨架记录，不允许修改");
            return;
        }
        Path file = zoneFile(view, zoneName);
        try {
            if (type == RecordType.MX) {
                ZoneFileEditor.validateMx(request.value());
            }
            // C：缺省 TTL 同样继承本区 SOA Minimum，写回时逐条带显式 TTL 保证兼容
            replacement = ZoneFileEditor.newRecord(owner, type.name(),
                    effectiveTtl(request.ttl(), file, origin), request.value(), origin);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_RECORD", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 400, "INVALID_RECORD", "记录名称非法: " + e.getMessage());
            return;
        }
        if (!Files.isRegularFile(file)) {
            respondError(exchange, 404, "ZONE_NOT_FOUND", "Zone 不存在: " + zoneName);
            return;
        }
        try {
            ZoneRecordsDto records = withWriteLock(() -> {
                ZoneFileEditor.updateRecord(file, origin, owner, type.code(),
                        request.previousValue(), replacement);
                zoneManager.reload();
                return readRecords(file, zoneName, view);
            });
            HttpRouter.respondJson(exchange, 200, records);
            audit(exchange, zoneName, "Zone: " + zoneName + ", Action: updateRecord, View: "
                    + view + ", Record: " + request.name() + " " + request.type());
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
        } catch (NoSuchElementException e) {
            respondError(exchange, 404, "RECORD_NOT_FOUND", e.getMessage());
        } catch (IllegalArgumentException e) {
            respondError(exchange, 409, "RECORD_CONFLICT", e.getMessage());
        } catch (IOException e) {
            respondError(exchange, 500, "RECORD_UPDATE_FAILED", ioFailure("更新记录", e));
        }
    }

    /**
     * Zone 跨视图移动：锁内校验（源文件存在、目标视图目录存在、目标无同名 Zone）后
     * {@code Files.move(ATOMIC_MOVE)} 迁移 .zone 文件（不带 REPLACE_EXISTING，检查
     * 与移动同锁内完成，不存在竞态覆盖），完成后 {@code zoneManager.reload()}。
     */
    private void moveZone(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        ZoneMoveRequest request;
        try {
            request = readBody(exchange, ZoneMoveRequest.class);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_BODY", e.getMessage());
            return;
        }
        String view;
        String zoneName;
        String targetView;
        try {
            view = normalizeView(query.get("view"));
            zoneName = ZoneFileEditor.normalizeZoneName(query.get("zoneName"));
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_ZONE", e.getMessage());
            return;
        }
        try {
            targetView = normalizeView(request.targetView());
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_VIEW", e.getMessage());
            return;
        }
        if (targetView.equals(view)) {
            respondError(exchange, 400, "INVALID_VIEW", "目标视图不能与当前视图相同");
            return;
        }
        Path source = zoneFile(view, zoneName);
        Path target = zoneFile(targetView, zoneName);
        try {
            MoveZoneResult result = withWriteLock(() -> {
                if (!Files.isRegularFile(source)) {
                    return new MoveZoneResult(false, MoveZoneResult.Failure.ZONE_NOT_FOUND);
                }
                if (!Files.isDirectory(target.getParent())) {
                    return new MoveZoneResult(false, MoveZoneResult.Failure.VIEW_NOT_FOUND);
                }
                if (Files.exists(target)) {
                    return new MoveZoneResult(false, MoveZoneResult.Failure.TARGET_EXISTS);
                }
                moveZoneFile(source, target);
                zoneManager.reload();
                return new MoveZoneResult(true, MoveZoneResult.Failure.NONE);
            });
            if (!result.moved()) {
                switch (result.failure()) {
                    case ZONE_NOT_FOUND -> respondError(exchange, 404, "ZONE_NOT_FOUND",
                            "Zone 不存在: " + zoneName);
                    case VIEW_NOT_FOUND -> respondError(exchange, 404, "VIEW_NOT_FOUND",
                            "目标视图不存在: " + targetView);
                    case TARGET_EXISTS -> respondError(exchange, 409, "ZONE_EXISTS",
                            "目标视图已存在同名 Zone: " + zoneName);
                    default -> respondError(exchange, 500, "ZONE_MOVE_FAILED", "移动 Zone 失败");
                }
                return;
            }
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 500, "ZONE_MOVE_FAILED", ioFailure("移动 Zone", e));
            return;
        }
        HttpRouter.respondJson(exchange, 200, Map.of(
                "ok", true, "zoneName", zoneName, "fromView", view, "targetView", targetView));
        audit(exchange, zoneName, "Zone: " + zoneName + ", Action: move, FromView: "
                + view + ", TargetView: " + targetView);
    }

    private void createView(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        ZoneViewCreateRequest request;
        try {
            request = readBody(exchange, ZoneViewCreateRequest.class);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_BODY", e.getMessage());
            return;
        }
        String view;
        try {
            view = ZoneFileEditor.viewNameFromCidr(request.cidr());
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_CIDR", e.getMessage());
            return;
        }
        String displayName;
        try {
            displayName = ViewDisplayNames.normalize(request.displayName());
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_DISPLAY_NAME", e.getMessage());
            return;
        }
        Path root = zonesRoot();
        Path directory = root.resolve(view).normalize();
        if (!directory.startsWith(root)) {
            respondError(exchange, 400, "INVALID_VIEW", "视图路径越界");
            return;
        }
        CidrBlock wanted = ViewDirectoryName.parse(view);
        try {
            String finalDisplayName = displayName;
            boolean created = withWriteLock(() -> {
                // B3 语义查重：同名目录之外，任何可解析的 v4_/v6_ 目录若与本 CIDR
                // 前缀逐字节相同也拒绝创建（存量非压缩风格目录同样命中）。
                if (Files.exists(directory) || hasSamePrefixView(root, wanted)) {
                    return false;
                }
                Files.createDirectories(directory);
                if (finalDisplayName != null) {
                    ViewDisplayNames.update(root, view, finalDisplayName);
                }
                zoneManager.reload();
                return true;
            });
            if (!created) {
                respondError(exchange, 409, "VIEW_EXISTS", "视图已存在: " + view);
                return;
            }
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 500, "VIEW_CREATE_FAILED", ioFailure("创建视图", e));
            return;
        }
        HttpRouter.respondJson(exchange, 200, Map.of(
                "ok", true, "view", view,
                "displayName", displayName == null ? view : displayName));
        audit(exchange, view, "Zone: " + view + ", Action: createView, DisplayName: "
                + (displayName == null ? view : displayName));
    }

    /**
     * 判断 root 下是否已有目录与 wanted 构成同一 CIDR 前缀（B3 语义查重）。
     * 必须逐字节比较 {@code ip().bytes()}：{@code IpAddress} 为含 byte[] 分量的 record，
     * 其 {@code equals}/{@code CidrBlock.equals} 对数组是引用语义，直接判重恒 false。
     */
    private static boolean hasSamePrefixView(Path root, CidrBlock wanted) throws IOException {
        if (wanted == null) {
            return false;
        }
        try (Stream<Path> stream = Files.list(root)) {
            for (Path dir : stream.toList()) {
                if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                CidrBlock existing = ViewDirectoryName.parse(dir.getFileName().toString());
                if (existing != null && sameCidr(existing, wanted)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean sameCidr(CidrBlock a, CidrBlock b) {
        return a.prefixLength() == b.prefixLength()
                && a.ip().version() == b.ip().version()
                && Arrays.equals(a.ip().bytes(), b.ip().bytes());
    }

    /**
     * 新建/修改记录的缺省 TTL（C 修复）：未显式指定且 Zone 文件存在时继承该区
     * SOA Minimum（{@link ZoneFileEditor#zoneDefaultTtl}）；显式指定或文件缺失
     * 维持原语义（newRecord 内置 {@code DEFAULT_TTL} 兜底）。
     */
    private static Integer effectiveTtl(Integer requested, Path file, Name origin) {
        if (requested != null || !Files.isRegularFile(file)) {
            return requested;
        }
        return ZoneFileEditor.zoneDefaultTtl(file, origin);
    }

    /**
     * 修改视图展示名：只更新 views.json，绝不重命名物理目录。
     *
     * <p>物理 ID 保持为 {view}，因此 Zone 文件路径、ZoneManager watcher 与其他配置引用均不失效。
     * default 允许改展示名，但物理 ID 永远是 default 且不可删除。</p>
     */
    private void renameView(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        String view;
        try {
            view = normalizeView(query.get("view"));
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_VIEW", e.getMessage());
            return;
        }
        ZoneViewRenameRequest request;
        try {
            request = readBody(exchange, ZoneViewRenameRequest.class);
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_BODY", e.getMessage());
            return;
        }
        String displayName;
        try {
            displayName = ViewDisplayNames.normalize(request.displayName());
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_DISPLAY_NAME", e.getMessage());
            return;
        }
        Path root = zonesRoot();
        Path directory = root.resolve(view).normalize();
        if (!directory.startsWith(root)) {
            respondError(exchange, 400, "INVALID_VIEW", "视图路径越界");
            return;
        }
        try {
            boolean updated = withWriteLock(() -> {
                boolean exists = ViewDirectoryName.DEFAULT.equals(view)
                        || Files.isDirectory(directory);
                if (!exists) {
                    return false;
                }
                // 只更新 views.json，物理目录名保持不变
                ViewDisplayNames.update(root, view, displayName);
                zoneManager.reload();
                return true;
            });
            if (!updated) {
                respondError(exchange, 404, "VIEW_NOT_FOUND", "视图不存在: " + view);
                return;
            }
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_DISPLAY_NAME", e.getMessage());
            return;
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
            return;
        } catch (IOException e) {
            respondError(exchange, 500, "VIEW_RENAME_FAILED", ioFailure("重命名视图", e));
            return;
        }
        HttpRouter.respondJson(exchange, 200, Map.of(
                "ok", true, "view", view,
                "displayName", ViewDisplayNames.displayName(root, view)));
        audit(exchange, view, "Zone: " + view + ", Action: renameView, DisplayName: " + displayName);
    }

    private void deleteViewZones(HttpExchange exchange, Map<String, String> query) throws IOException {
        if (!ensureEnabled(exchange)) {
            return;
        }
        String view;
        try {
            view = normalizeView(query.get("view"));
        } catch (IllegalArgumentException e) {
            respondError(exchange, 400, "INVALID_VIEW", e.getMessage());
            return;
        }
        if (ViewDirectoryName.DEFAULT.equals(view)) {
            respondError(exchange, 400, "INVALID_VIEW", "不允许在分网段页删除 default 基线视图");
            return;
        }
        Path root = zonesRoot();
        Path directory = root.resolve(view).normalize();
        if (!directory.startsWith(root)) {
            respondError(exchange, 400, "INVALID_VIEW", "视图路径越界");
            return;
        }
        try {
            ViewDeleteResult result = withWriteLock(() -> {
                if (!Files.isDirectory(directory)) {
                    return new ViewDeleteResult(-1, false);
                }
                int count = 0;
                try (Stream<Path> stream = Files.list(directory)) {
                    for (Path path : stream.toList()) {
                        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
                        if (Files.isRegularFile(path) && name.endsWith(ZONE_SUFFIX)) {
                            Files.delete(path);
                            count++;
                        }
                    }
                }
                boolean viewDeleted = false;
                // 防御：default 基线目录绝不删除（前面已 400 拒绝，这里再兜底一次）
                String dirName = directory.getFileName() == null
                        ? "" : directory.getFileName().toString();
                if (!ViewDirectoryName.DEFAULT.equalsIgnoreCase(dirName)) {
                    try (Stream<Path> remaining = Files.list(directory)) {
                        if (remaining.findAny().isEmpty()) {
                            Files.delete(directory);
                            viewDeleted = true;
                        }
                    }
                }
                if (viewDeleted) {
                    // 目录已删除，清理 views.json 中残留的展示名映射
                    ViewDisplayNames.remove(root, view);
                }
                zoneManager.reload();
                return new ViewDeleteResult(count, viewDeleted);
            });
            if (result.deleted() < 0) {
                respondError(exchange, 404, "VIEW_NOT_FOUND", "视图不存在: " + view);
                return;
            }
            HttpRouter.respondJson(exchange, 200, Map.of(
                    "ok", true, "view", view,
                    "deleted", result.deleted(), "viewDeleted", result.viewDeleted()));
            audit(exchange, view, "Zone: " + view + ", Action: deleteView, Deleted: "
                    + result.deleted() + ", ViewDeleted: " + result.viewDeleted());
        } catch (ServiceBusyException e) {
            respondError(exchange, 503, "SERVICE_BUSY", e.getMessage());
        } catch (IOException e) {
            respondError(exchange, 500, "VIEW_DELETE_FAILED", ioFailure("删除视图 Zone", e));
        }
    }

    /**
     * 读取 Zone 记录并转 DTO：坏行（如外部导入的超长 TXT）经
     * {@link ZoneFileEditor#read(Path, Name, List)} 容错跳过并收集警告，
     * 随记录集一起返回给前端提示——绝不因单条毒化记录让整个 Zone 的
     * 读取接口 500。
     */
    private ZoneRecordsDto readRecords(Path file, String zoneName, String view)
            throws IOException {
        Name origin = origin(zoneName);
        List<String> warnings = new ArrayList<>();
        List<Record> records = ZoneFileEditor.read(file, origin, warnings);
        return new ZoneRecordsDto(zoneName, view,
                ZoneFileEditor.toDtos(records, origin), warnings);
    }

    private ZoneStatusDto buildStatus() {
        ZoneSnapshot snapshot = zoneManager.snapshot();
        Path root = zonesRoot();
        Map<String, String> displayNames = ViewDisplayNames.load(root);
        List<ZoneStatusDto.ViewItem> views = new ArrayList<>();
        // default 视图始终返回（目录缺失时快照侧也有空 default 兜底）
        views.add(new ZoneStatusDto.ViewItem(ViewDirectoryName.DEFAULT,
                ViewDisplayNames.displayName(displayNames, ViewDirectoryName.DEFAULT)));
        // 网段视图直接扫物理目录（含无 .zone 的空目录）：与 createView 的查重
        // （Files.exists(directory)）基于同一份物理状态，保证新建的空视图立即
        // 出现在 status 中；快照层仍不收录空视图，解析链路不受影响
        for (String id : listNetworkViewIds(root, snapshot)) {
            views.add(new ZoneStatusDto.ViewItem(id,
                    ViewDisplayNames.displayName(displayNames, id)));
        }
        List<ZoneStatusDto.ZoneItem> zones = new ArrayList<>();
        for (ZoneView view : snapshot.allViews()) {
            for (ZoneData zone : view.zones()) {
                long updated = zone.lastModifiedEpochMs() > 0
                        ? zone.lastModifiedEpochMs() : snapshot.loadedAtEpochMs();
                zones.add(new ZoneStatusDto.ZoneItem(zone.origin(), view.name(),
                        zone.recordCount(), updated));
            }
        }
        return new ZoneStatusDto(views, zones, zoneManager.watching());
    }

    /**
     * 扫描 zones 根目录下的网段视图 ID（{@code v4_/v6_} 目录，含空目录）。
     *
     * <p>{@code default} 目录由调用方固定返回，此处天然排除（{@code parse} 对非
     * {@code v4_/v6_} 前缀返回 null）。扫描失败时回退快照中的网段视图，保证
     * status 接口不会因目录 IO 问题而 500。</p>
     *
     * @param root     zones 根目录
     * @param snapshot 当前快照（仅作回退数据源）
     * @return 排序去重后的网段视图 ID 列表
     */
    private static List<String> listNetworkViewIds(Path root, ZoneSnapshot snapshot) {
        try (Stream<Path> stream = Files.list(root)) {
            return stream.filter(Files::isDirectory)
                    .map(path -> path.getFileName().toString())
                    .filter(name -> ViewDirectoryName.parse(name) != null)
                    .map(name -> name.toLowerCase(Locale.ROOT))
                    .distinct()
                    .sorted()
                    .toList();
        } catch (IOException e) {
            return snapshot.allViews().stream()
                    .map(ZoneView::name)
                    .filter(name -> !ViewDirectoryName.DEFAULT.equals(name))
                    .sorted()
                    .toList();
        }
    }

    private Path zonesRoot() {
        return zoneManager.zonesDirectory().toAbsolutePath().normalize();
    }

    private Path zoneFile(String view, String zoneName) {
        Path root = zonesRoot();
        Path directory = root.resolve(view).normalize();
        Path file = directory.resolve(zoneName + ZONE_SUFFIX).normalize();
        if (!directory.startsWith(root) || !file.startsWith(directory)) {
            throw new IllegalArgumentException("目标路径越界");
        }
        return file;
    }

    private static String normalizeView(String raw) {
        String view = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (ViewDirectoryName.DEFAULT.equals(view)) {
            return ViewDirectoryName.DEFAULT;
        }
        if (ViewDirectoryName.parse(view) == null) {
            throw new IllegalArgumentException(
                    "视图目录必须为 default 或 v4_<cidr> / v6_<cidr>");
        }
        return view;
    }

    /**
     * REVERSE 区名守卫（B2）：必须以 {@code .in-addr.arpa} / {@code .ip6.arpa} 结尾，
     * 且后缀之前的前缀段逐标签形制合法（ip6 单十六进制字符、in-addr 0..255 十进制），
     * 杜绝 {@code 2001-db8.ip6.arpa}、漏段等建出恒 NXDOMAIN 的无效反向区。
     * 不硬性要求 32 nibble / 4 组八位组——部分委托反向区（RFC 2317 等）合法，必须放行。
     */
    private static void validateReverseZoneName(String zoneName, String type) {
        if (!"REVERSE".equals(type)) {
            return;
        }
        if (zoneName.endsWith(".ip6.arpa")) {
            int nibbles = zoneName.length() - ".ip6.arpa".length();
            if (nibbles <= 0) {
                throw new IllegalArgumentException("ip6.arpa 反向区名必须以十六进制半字节段开头");
            }
            for (String label : zoneName.substring(0, nibbles).split("\\.")) {
                if (label.length() != 1 || Character.digit(label.charAt(0), 16) < 0) {
                    throw new IllegalArgumentException("ip6.arpa 前缀段标签必须为单个十六进制字符: " + label);
                }
            }
            return;
        }
        if (zoneName.endsWith(".in-addr.arpa")) {
            String octets = zoneName.substring(0, zoneName.length() - ".in-addr.arpa".length());
            if (octets.isEmpty()) {
                throw new IllegalArgumentException("in-addr.arpa 反向区名必须以十进制段开头");
            }
            for (String label : octets.split("\\.")) {
                if (label.isEmpty() || label.length() > 3
                        || label.chars().anyMatch(c -> c < '0' || c > '9')
                        || Integer.parseInt(label) > 255) {
                    throw new IllegalArgumentException("in-addr.arpa 前缀段标签必须为 0..255 十进制: " + label);
                }
            }
            return;
        }
        throw new IllegalArgumentException("REVERSE 区的区名必须以 .in-addr.arpa 或 .ip6.arpa 结尾");
    }

    private static String normalizeZoneType(String raw) {
        String type = raw == null || raw.isBlank()
                ? "FORWARD" : raw.trim().toUpperCase(Locale.ROOT);
        if (!"FORWARD".equals(type) && !"REVERSE".equals(type)) {
            throw new IllegalArgumentException("Zone 类型必须为 FORWARD 或 REVERSE");
        }
        return type;
    }

    private static RecordType parseRecordType(String raw) {
        String type = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        if (type.isEmpty()) {
            throw new IllegalArgumentException("缺少记录类型");
        }
        try {
            return RecordType.valueOf(type);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("不支持的记录类型: " + raw, e);
        }
    }

    private static Name origin(String zoneName) {
        try {
            return Name.fromString(zoneName + ".");
        } catch (TextParseException e) {
            throw new IllegalArgumentException("Zone 名称非法: " + zoneName, e);
        }
    }

    private <T> T withWriteLock(WriteAction<T> action) throws IOException {
        // 写锁带超时获取（防死锁降级）：无参 lock() 在持锁线程因磁盘 I/O 卡死时
        // 会让后续全部写请求（含 DDNS 与 Zone 修改）无限期排队，管理面假死。
        boolean acquired;
        try {
            acquired = writeLock.tryLock(WRITE_LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ServiceBusyException("系统正忙，请稍后重试");
        }
        if (!acquired) {
            throw new ServiceBusyException("系统正忙，请稍后重试");
        }
        try {
            return action.run();
        } finally {
            writeLock.unlock();
        }
    }

    /**
     * 500 错误响应脱敏：文件系统异常（如 ENAMETOOLONG 的 FileSystemException）的
     * {@code getMessage()} 回显服务器绝对路径，绝不下发前端（信息泄露红线）。
     * 响应只携带操作文案与异常简单类名，详细堆栈仅写入本地 ERROR 日志。
     *
     * @param operation 用户可读的操作名（如「创建 Zone」）
     * @param e         底层异常
     * @return 脱敏后的响应消息
     */
    private static String ioFailure(String operation, Exception e) {
        System.err.println("[ERROR] " + operation + "失败: " + e);
        e.printStackTrace(System.err);
        return operation + "失败(" + e.getClass().getSimpleName() + ")";
    }

    /**
     * 记录 ZONE_UPDATE 审计（非阻塞 offer，绝不拖慢写操作响应）：
     * {@code user=Bearer 会话用户名, clientIp=请求来源, action=ZONE_UPDATE,
     * target=Zone/视图名, detail="Zone: xxx, Action: xxx"}。
     * Zone 写操作是权威解析数据的唯一变更入口，任何创建/修改/删除/移动都必须留痕，
     * 否则攻击者篡改解析记录后将无迹可查（等保「安全审计」红线）。
     *
     * @param exchange 当前请求（用于反解用户名与客户端 IP）
     * @param target   作用对象（Zone 名或视图 ID）
     * @param details  附加描述（形如 {@code Zone: xxx, Action: create}）
     */
    private void audit(HttpExchange exchange, String target, String details) {
        if (auditLog == null) {
            return;
        }
        auditLog.record(resolveUsername(exchange), SecurityAuditFilter.clientIpOf(exchange),
                "ZONE_UPDATE", target, details);
    }

    /**
     * 反解操作者用户名：优先 Bearer 会话（{@code HttpRouter.bearerToken}）；
     * 会话缺失/失效时回退 {@code admin}（本管理面单管理员模型下的安全默认值）。
     */
    private String resolveUsername(HttpExchange exchange) {
        String token = HttpRouter.bearerToken(exchange);
        if (auth != null && token != null) {
            AuthService.Session session = auth.validate(token);
            if (session != null) {
                return session.username();
            }
        }
        return "admin";
    }

    private static void moveAtomically(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Zone 文件跨目录移动：优先 {@code ATOMIC_MOVE}（同卷瞬时迁移，watcher 只会看到
     * 完整旧/新状态）；文件系统不支持时回退普通 move。不带 {@code REPLACE_EXISTING}，
     * 目标已存在直接失败——存在性检查与移动同锁内完成，不存在竞态覆盖。
     */
    private static void moveZoneFile(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target);
        }
    }

    private boolean ensureEnabled(HttpExchange exchange) throws IOException {
        if (zoneManager != null) {
            return true;
        }
        respondError(exchange, 503, "ZONE_DISABLED", "本地 Zone 功能未启用");
        return false;
    }

    private static <T> T readBody(HttpExchange exchange, Class<T> type) throws IOException {
        try {
            return JsonSupport.read(exchange.getRequestBody(), type);
        } catch (IOException e) {
            throw new IllegalArgumentException("请求体 JSON 非法: " + e.getMessage(), e);
        }
    }

    private static void respondError(HttpExchange exchange, int status,
                                     String code, String message) throws IOException {
        HttpRouter.respondJson(exchange, status, ApiError.of(code, message));
    }

    /**
     * 文件名校验：取 basename、强制 .zone、仅允许 DNS 常用文件名字符。
     * 拒绝 {@code ..} 与隐藏文件，防止路径穿越/误写。
     */
    private static String safeFileName(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("缺少文件名");
        }
        String normalized = raw.replace('\\', '/');
        if (normalized.equals("..") || normalized.startsWith("../")
                || normalized.contains("/../") || normalized.endsWith("/..")) {
            throw new IllegalArgumentException("文件名包含非法路径片段");
        }
        int slash = normalized.lastIndexOf('/');
        String name = (slash >= 0 ? normalized.substring(slash + 1) : normalized).trim();
        if (name.isEmpty() || name.length() > 200) {
            throw new IllegalArgumentException("文件名长度非法");
        }
        if (name.startsWith(".") || name.contains("..")) {
            throw new IllegalArgumentException("文件名包含非法路径片段");
        }
        if (!name.toLowerCase(Locale.ROOT).endsWith(ZONE_SUFFIX)) {
            throw new IllegalArgumentException("仅支持 .zone 文件");
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
            if (!allowed) {
                throw new IllegalArgumentException("文件名包含非法字符: " + c);
            }
        }
        return name;
    }

    /** 删除视图结果：删除的 Zone 数 + 目录是否被一并删除。 */
    private record ViewDeleteResult(int deleted, boolean viewDeleted) {
    }

    /** Zone 移动结果：成功标志 + 锁内检查失败原因（映射 HTTP 错误码）。 */
    private record MoveZoneResult(boolean moved, Failure failure) {

        /** 移动前置检查失败原因。 */
        enum Failure {
            /** 无失败。 */
            NONE,
            /** 源 .zone 文件不存在。 */
            ZONE_NOT_FOUND,
            /** 目标视图目录不存在。 */
            VIEW_NOT_FOUND,
            /** 目标视图已有同名 Zone。 */
            TARGET_EXISTS
        }

    }

    /** 写锁内执行的文件操作。 */
    @FunctionalInterface
    private interface WriteAction<T> {
        T run() throws IOException;
    }
}
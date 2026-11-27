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

package com.example.dns.web.license;

import com.example.dns.filter.rule.FilterRuleGroup;
import com.example.dns.filter.rule.RuleGroupType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * API 源管理器测试：目录视图、开关加载/卸载、版本缓存复用、持久化重启恢复、
 * 加载失败错误态与回调隔离（全部离线，Downloader 注入假实现）。
 */
class ApiRuleSourceManagerTest {

    private static final String API_KEY = "yian1234567890abcd";
    private static final String DEFAULT_RULES = "# 注释行\nads.example\ntracker.example\n";

    @TempDir
    Path tempDir;

    private Path rulesDir;
    private FakeDownloader downloader;
    private ApiRuleSourceManager manager;

    @BeforeEach
    void setUp() {
        rulesDir = tempDir.resolve("rules");
        downloader = new FakeDownloader();
        manager = ApiRuleSourceManager.open(rulesDir, downloader);
    }

    @AfterEach
    void tearDown() {
        if (manager != null) {
            manager.close();
        }
    }

    private static CatalogSource meta(String id, String listType, int declaredRuleCount,
                                      String version) {
        return new CatalogSource(id, "名称-" + id, "描述-" + id, "FREE", listType,
                declaredRuleCount, version, "2026-01-01T00:00:00Z",
                "https://download.example/" + id + ".txt");
    }

    private ApiSourceView view(String id) {
        return manager.views().stream()
                .filter(v -> v.id().equals(id))
                .findFirst()
                .orElseThrow(() -> new AssertionError("缺少视图: " + id));
    }

    // Test scenario: 仅刷新目录时展示目录元数据，状态为未加载且开关关闭
    @Test
    void refreshCatalogExposesMetadataBeforeLoading() {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 100, "v1")));

        assertTrue(manager.hasSource("alpha"));
        ApiSourceView view = view("alpha");
        assertEquals("名称-alpha", view.name());
        assertEquals("BLACK", view.listType());
        assertEquals(100, view.ruleCount(), "未加载时应展示目录声明的规则数");
        assertEquals("v1", view.version());
        assertEquals("2026-01-01T00:00:00Z", view.updatedAt());
        assertFalse(view.enabled());
        assertEquals("NOT_LOADED", view.loadedStatus());
        assertEquals("", view.lastError());
        assertTrue(manager.compiledGroups().isEmpty());
        assertFalse(manager.hasSource("missing"));
    }

    // Test scenario: 新目录整体替换旧快照，null 与空 id 条目被忽略
    @Test
    void refreshCatalogReplacesSnapshotAndSkipsInvalidEntries() {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 1, "v1")));
        manager.refreshCatalog(null);
        assertTrue(manager.views().isEmpty(), "null 目录应清空快照");

        manager.refreshCatalog(List.of(
                meta("", "BLACK", 1, "v1"),
                meta("   ", "BLACK", 1, "v1"),
                meta("beta", "BLACK", 2, "v2")));
        assertEquals(1, manager.views().size());
        assertEquals("beta", manager.views().get(0).id());
    }

    // Test scenario: 开启源触发下载、解析、编译为 api-id 组并通知引擎重建
    @Test
    void enableLoadsRulesAndPublishesCompiledGroup() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 100, "v1")));
        AtomicInteger notifications = new AtomicInteger();
        manager.onChange(notifications::incrementAndGet);

        manager.enable("alpha", API_KEY);

        assertEquals(1, downloader.calls.get());
        assertEquals(API_KEY, downloader.lastApiKey.get(), "下载必须携带当前绑定的 API Key");
        ApiSourceView view = view("alpha");
        assertTrue(view.enabled());
        assertEquals("LOADED", view.loadedStatus());
        assertEquals(2, view.ruleCount(), "规则数应为实际解析结果数，而非目录声明值");
        assertEquals("", view.lastError());

        assertEquals(1, manager.compiledGroups().size());
        FilterRuleGroup group = manager.compiledGroups().get(0);
        assertEquals("api-alpha", group.id());
        assertEquals("名称-alpha", group.name());
        assertSame(RuleGroupType.BLOCKLIST, group.type());
        assertEquals(2, group.ruleCount());
        assertEquals(1, notifications.get(), "加载完成后应触发一次变更回调");
    }

    // Test scenario: WHITE 类型源的编译子树类型为 ALLOWLIST
    @Test
    void whiteListSourceCompilesAsAllowlistGroup() throws Exception {
        manager.refreshCatalog(List.of(meta("white1", "WHITE", 2, "v1")));

        manager.enable("white1", API_KEY);

        assertSame(RuleGroupType.ALLOWLIST, manager.compiledGroups().get(0).type());
    }

    // Test scenario: 关闭源立即卸载编译子树，但磁盘缓存保留以便再次开启
    @Test
    void disableUnloadsRulesButKeepsCache() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 100, "v1")));
        manager.enable("alpha", API_KEY);
        AtomicInteger notifications = new AtomicInteger();
        manager.onChange(notifications::incrementAndGet);

        manager.disable("alpha");

        ApiSourceView view = view("alpha");
        assertFalse(view.enabled());
        assertEquals("NOT_LOADED", view.loadedStatus());
        assertTrue(manager.compiledGroups().isEmpty(), "关闭后规则必须立即失效");
        assertTrue(Files.isRegularFile(rulesDir.resolve("cache-api").resolve("alpha.rules")),
                "关闭只卸载内存子树，缓存文件应保留");
        assertEquals(1, notifications.get());
    }

    // Test scenario: 版本不变时关闭再开启复用缓存，不重复下载
    @Test
    void reEnableReusesCacheWhenVersionUnchanged() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 100, "v1")));
        manager.enable("alpha", API_KEY);
        manager.disable("alpha");

        manager.enable("alpha", API_KEY);

        assertEquals(1, downloader.calls.get(), "版本一致应直接复用本地缓存");
        assertEquals("LOADED", view("alpha").loadedStatus());
    }

    // Test scenario: 目录版本变化后再次开启强制重新下载并刷新规则内容
    @Test
    void versionChangeForcesFreshDownload() throws Exception {
        CatalogSource v1 = meta("alpha", "BLACK", 2, "v1");
        manager.refreshCatalog(List.of(v1));
        manager.enable("alpha", API_KEY);
        manager.disable("alpha");
        assertEquals(2, view("alpha").ruleCount());

        downloader.contents.put(v1.downloadUrl(), "changed.example\n");
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 1, "v2")));
        manager.enable("alpha", API_KEY);

        assertEquals(2, downloader.calls.get(), "版本变化必须重新下载");
        assertEquals("v2", view("alpha").version());
        assertEquals(1, view("alpha").ruleCount(), "规则数应刷新为新版本解析结果");
        assertEquals(1, manager.compiledGroups().get(0).ruleCount());
    }

    // Test scenario: 重启后用磁盘目录/启用集合/缓存恢复 LOADED 状态且不再下载
    @Test
    void reopenRestoresLoadedStateWithoutDownloading() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 100, "v1")));
        manager.enable("alpha", API_KEY);
        manager.close();

        FakeDownloader afterRestart = new FakeDownloader();
        manager = ApiRuleSourceManager.open(rulesDir, afterRestart);

        assertEquals(0, afterRestart.calls.get(), "重启恢复不得发起下载");
        ApiSourceView view = view("alpha");
        assertTrue(view.enabled());
        assertEquals("LOADED", view.loadedStatus());
        assertEquals(2, view.ruleCount());
        assertEquals(1, manager.compiledGroups().size());
        assertEquals("api-alpha", manager.compiledGroups().get(0).id());
    }

    // Test scenario: 启用集合含该源但缓存文件丢失时，重启后显示启用但未加载
    @Test
    void reopenWithMissingCacheShowsNotLoaded() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 100, "v1")));
        manager.enable("alpha", API_KEY);
        Files.delete(rulesDir.resolve("cache-api").resolve("alpha.rules"));
        manager.close();

        manager = ApiRuleSourceManager.open(rulesDir, downloader);

        ApiSourceView view = view("alpha");
        assertTrue(view.enabled(), "启用集合仍记录该源");
        assertEquals("NOT_LOADED", view.loadedStatus());
        assertEquals(100, view.ruleCount(), "未加载时回退展示目录声明规则数");
        assertTrue(manager.compiledGroups().isEmpty());
    }

    // Test scenario: 开启目录中不存在的源抛出 IllegalArgumentException
    @Test
    void enableUnknownSourceIsRejected() {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 1, "v1")));

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> manager.enable("missing", API_KEY));
        assertTrue(error.getMessage().contains("missing"));
        assertEquals(0, downloader.calls.get());
    }

    // Test scenario: 未配置 API Key（null 或空白）时拒绝加载
    @Test
    void enableWithoutApiKeyIsRejected() {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 1, "v1")));

        assertThrows(IllegalStateException.class, () -> manager.enable("alpha", null));
        assertThrows(IllegalStateException.class, () -> manager.enable("alpha", "  "));
        assertEquals(0, downloader.calls.get());
    }

    // Test scenario: 下载抛 IOException 时记录 ERROR 状态与失败原因，且不发布任何编译组
    @Test
    void downloadFailureIsRecordedAsErrorState() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 100, "v1")));
        downloader.failure = new IOException("boom");

        IOException error = assertThrows(IOException.class, () -> manager.enable("alpha", API_KEY));

        assertEquals("boom", error.getMessage());
        ApiSourceView view = view("alpha");
        assertFalse(view.enabled());
        assertEquals("ERROR", view.loadedStatus());
        assertEquals("boom", view.lastError());
        assertTrue(manager.compiledGroups().isEmpty());
    }

    // Test scenario: 缓存元数据损坏时判定版本不匹配，触发重新下载修复
    @Test
    void corruptedCacheMetadataTriggersRedownload() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 2, "v1")));
        manager.enable("alpha", API_KEY);
        manager.disable("alpha");
        Files.writeString(rulesDir.resolve("cache-api").resolve("alpha.meta.json"),
                "corrupted", StandardCharsets.UTF_8);

        manager.enable("alpha", API_KEY);

        assertEquals(2, downloader.calls.get());
        assertEquals("LOADED", view("alpha").loadedStatus());
    }

    // Test scenario: 规则文件无有效规则时状态为 LOADED 但不向引擎发布空组
    @Test
    void emptyRuleListLoadsWithoutPublishingGroup() throws Exception {
        CatalogSource source = meta("alpha", "BLACK", 5, "v1");
        downloader.contents.put(source.downloadUrl(), "# 仅注释\n\n");
        manager.refreshCatalog(List.of(source));

        manager.enable("alpha", API_KEY);

        ApiSourceView view = view("alpha");
        assertTrue(view.enabled());
        assertEquals("LOADED", view.loadedStatus());
        assertEquals(0, view.ruleCount());
        assertTrue(manager.compiledGroups().isEmpty(), "空组不得进入引擎快照");
    }

    // Test scenario: 管理器关闭后拒绝再次开启源
    @Test
    void enableAfterCloseIsRejected() {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 1, "v1")));
        manager.close();

        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> manager.enable("alpha", API_KEY));
        assertTrue(error.getMessage().contains("关闭"));
        assertEquals(0, downloader.calls.get());
    }

    // Test scenario: 下载被中断时透传 InterruptedException 并恢复中断标志
    @Test
    void interruptedDownloadPropagatesAndKeepsInterruptFlag() {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 1, "v1")));
        downloader.interrupt = true;
        try {
            assertThrows(InterruptedException.class, () -> manager.enable("alpha", API_KEY));
            assertTrue(Thread.currentThread().isInterrupted(), "中断标志必须被恢复");
            assertEquals("NOT_LOADED", view("alpha").loadedStatus());
            assertTrue(manager.compiledGroups().isEmpty());
        } finally {
            Thread.interrupted();
        }
    }

    // Test scenario: 变更监听器抛异常不影响开关结果（仅记录告警）
    @Test
    void changeListenerFailureIsIsolated() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 1, "v1")));
        manager.onChange(() -> {
            throw new RuntimeException("listener boom");
        });

        manager.enable("alpha", API_KEY);

        assertEquals("LOADED", view("alpha").loadedStatus());

        assertEquals(1, manager.compiledGroups().size());
    }

    // Test scenario: 关闭完全未知的源抛出 IllegalArgumentException
    @Test
    void disableUnknownSourceIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> manager.disable("ghost"));
    }

    // Test scenario: 缓存目录无法创建时构造失败并抛出 IllegalStateException
    @Test
    void openFailsWhenCacheDirCannotBeCreated() throws Exception {
        Path occupied = tempDir.resolve("occupied-by-file");
        Files.writeString(occupied, "not-a-directory", StandardCharsets.UTF_8);

        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> ApiRuleSourceManager.open(occupied, downloader));
        assertTrue(error.getMessage().contains("缓存目录"), error.getMessage());
    }

    // Test scenario: 目录快照文件损坏时启动降级为空目录，不抛出异常
    @Test
    void corruptedCatalogSnapshotIsIgnoredOnOpen() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 1, "v1")));
        Files.writeString(rulesDir.resolve("api-catalog.json"), "not-json",
                StandardCharsets.UTF_8);
        manager.close();

        manager = ApiRuleSourceManager.open(rulesDir, downloader);

        assertTrue(manager.views().isEmpty(), "损坏快照应降级为空目录");
        assertFalse(manager.hasSource("alpha"));
    }

    // Test scenario: 下载桩抛运行时异常时同样记录 ERROR 状态并原样抛出
    @Test
    void runtimeFailureFromDownloaderIsRecordedAsError() throws Exception {
        Path runtimeDir = tempDir.resolve("runtime-rules");
        ApiRuleSourceManager runtimeManager = ApiRuleSourceManager.open(runtimeDir,
                (url, key, target) -> {
                    throw new IllegalStateException("runtime boom");
                });
        try {
            runtimeManager.refreshCatalog(List.of(meta("alpha", "BLACK", 1, "v1")));

            IllegalStateException error = assertThrows(IllegalStateException.class,
                    () -> runtimeManager.enable("alpha", API_KEY));

            assertEquals("runtime boom", error.getMessage());
            ApiSourceView view = runtimeManager.views().get(0);
            assertEquals("ERROR", view.loadedStatus());
            assertEquals("runtime boom", view.lastError());
            assertTrue(runtimeManager.compiledGroups().isEmpty());
        } finally {
            runtimeManager.close();
        }
    }

    // Test scenario: 启用集合文件路径被目录占用导致写盘失败时，加载结果仍生效（仅告警）
    @Test
    void enabledStateWriteFailureIsTolerated() throws Exception {
        Files.createDirectories(rulesDir.resolve("api-enabled.tsv"));
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 2, "v1")));

        manager.enable("alpha", API_KEY);

        assertEquals("LOADED", view("alpha").loadedStatus());
        assertEquals(1, manager.compiledGroups().size());
    }

    // Test scenario: 重启时目录中存在但未启用的源显示为未加载，且不触发下载
    @Test
    void reopenKeepsDisabledSourceNotLoaded() throws Exception {
        manager.refreshCatalog(List.of(meta("alpha", "BLACK", 100, "v1")));
        manager.close();

        manager = ApiRuleSourceManager.open(rulesDir, downloader);

        ApiSourceView view = view("alpha");
        assertFalse(view.enabled());
        assertEquals("NOT_LOADED", view.loadedStatus());
        assertEquals(100, view.ruleCount(), "未启用时回退展示目录声明规则数");
        assertTrue(manager.compiledGroups().isEmpty());
        assertEquals(0, downloader.calls.get());
    }

    /** 离线下载桩：按 URL 写入预置规则内容，可注入失败/中断，并记录调用次数与 Key。 */
    private static final class FakeDownloader implements ApiRuleSourceManager.Downloader {

        private final AtomicInteger calls = new AtomicInteger();
        private final Map<String, String> contents = new ConcurrentHashMap<>();
        private final AtomicReferenceHolder lastApiKey = new AtomicReferenceHolder();
        private volatile IOException failure;
        private volatile boolean interrupt;

        @Override
        public void download(String url, String apiKey, Path target)
                throws IOException, InterruptedException {
            calls.incrementAndGet();
            if (interrupt) {
                throw new InterruptedException("download interrupted");
            }
            if (failure != null) {
                throw failure;
            }
            lastApiKey.set(apiKey);
            String content = contents.getOrDefault(url, DEFAULT_RULES);
            Files.createDirectories(target.getParent());
            Files.writeString(target, content, StandardCharsets.UTF_8);
        }
    }

    /** 简单可变的字符串持有者（避免测试类里再引入 AtomicReference 泛型噪音）。 */
    private static final class AtomicReferenceHolder {
        private volatile String value;

        void set(String value) {
            this.value = value;
        }

        String get() {
            return value;
        }
    }
}
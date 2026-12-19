/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.proxy;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-12 / P1-8：内外网隔离基线文档校验（防漂移锁定，纯文档断言零运行时行为）。
 *
 * <p>三重锁定：① 双语 README 段落锚点与五部分结构完整（历史上 README_en 曾漏更，
 * 双语断言防再漏）；② 段落引用的每个配置键在 {@code config.example.yaml} 中
 * 真实存在（文档-示例一致性，红线：文档不得与代码/示例冲突）；③ 开关边界表述
 * 在位（全局约束：文档中运行时行为必须标注「仅 level2=true 生效 / 与开关无关」）。</p>
 */
class IsolationBaselineDocTest {

    /** 仓库根定位（surefire workdir=模块 basedir，双路径回退）。 */
    private static Path repoFile(String relative) {
        Path direct = Path.of(relative);
        return Files.exists(direct) ? direct : Path.of("..", relative);
    }

    private static String read(String relative) throws Exception {
        Path file = repoFile(relative);
        assertTrue(Files.exists(file), "文件必须存在: " + file.toAbsolutePath());
        return Files.readString(file, StandardCharsets.UTF_8);
    }

    @Test
    @DisplayName("双语段落锚点与五部分结构完整（双实例/双视图/边界清单/联动速查/开关边界）")
    void bilingualSectionsCarryFullStructure() throws Exception {
        String zh = read("README.md");
        assertTrue(zh.contains("**内外网隔离基线（P1-12 / P1-8）**"),
                "README.md 必须含 P1-12 段落锚点");
        for (String part : List.of("双实例部署（主形态", "双视图部署（辅助形态",
                "隔离边界清单", "与既有合规能力联动速查", "开关边界汇总")) {
            assertTrue(zh.contains(part), "中文段落缺少组成部分: " + part);
        }
        // 视图目录约定与代码常量一致（ViewDirectoryName：default/v4_/v6_ + 前缀长度）
        assertTrue(zh.contains("v4_192.168.1.0_24") && zh.contains("v6_2001_db8__32"),
                "视图目录示例必须与 ViewDirectoryName 解析口径一致");
        assertTrue(zh.contains("zones") && zh.contains("storage.dataDir"),
                "数据根隔离表述必须点名 storage.dataDir 与 zones");

        String en = read("README_en.md");
        assertTrue(en.contains("**Intranet/Internet isolation baseline (P1-12 / P1-8)**"),
                "README_en.md 必须含英文段落锚点（防英文版漏更）");
        for (String part : List.of("Dual-instance deployment (primary form",
                "Dual-view deployment (auxiliary form", "Isolation boundary checklist",
                "Interlock quick-reference", "Switch-boundary summary")) {
            assertTrue(en.contains(part), "英文段落缺少组成部分: " + part);
        }
        assertTrue(en.contains("v4_192.168.1.0_24") && en.contains("v6_2001_db8__32"),
                "英文视图目录示例必须同口径");
    }

    @Test
    @DisplayName("文档引用的配置键全部真实存在于 config.example.yaml（防漂移硬校验）")
    void everyReferencedConfigKeyExistsInExample() throws Exception {
        String example = read("config/config.example.yaml");
        // 文档键 → 示例文件中必须存在的实证文本（键行或注释引用均算存在）
        Map<String, String> referenced = new LinkedHashMap<>();
        referenced.put("web.bindAddress", "bindAddress:");
        referenced.put("web.tls.terminatedByProxy", "terminatedByProxy");
        referenced.put("web.tls.trustedProxies", "trustedProxies");
        referenced.put("compliance.level2Enabled", "level2Enabled");
        referenced.put("storage.dataDir", "dataDir:");
        referenced.put("server.dot.enabled", "dot:");
        referenced.put("server.doh.enabled", "doh:");
        referenced.put("server.tls.certFile", "certFile:");
        referenced.put("upstreams[].protocol", "upstreams:");
        referenced.put("server.allowRecursion", "allowRecursion");
        for (Map.Entry<String, String> entry : referenced.entrySet()) {
            assertTrue(example.contains(entry.getValue()),
                    "文档引用 " + entry.getKey() + " 但示例配置缺少实证文本「"
                            + entry.getValue() + "」——文档与示例已漂移");
        }
        String zh = read("README.md");
        for (String key : referenced.keySet()) {
            // allowRecursion 形态差异：文档中为 server.allowRecursion
            assertTrue(zh.contains(key), "中文段落必须完整引用配置键: " + key);
        }
    }

    @Test
    @DisplayName("开关边界表述在位：仅 level2=true 生效清单 + 与开关无关清单（双语）")
    void switchBoundaryStatementsPresent() throws Exception {
        String zh = read("README.md");
        assertTrue(zh.contains("仅 `level2Enabled=true` 生效") || zh.contains("仅在 level2Enabled=true"),
                "中文必须标注 level2 生效清单");
        assertTrue(zh.contains("与开关无关"), "中文必须标注与开关无关清单");
        // 边界正确性抽查：强制回环/H8/频控归 level2 清单，双实例/双视图归无关清单
        assertTrue(zh.contains("管理面强制回环"), "level2 清单必须含强制回环（H1）");
        assertTrue(zh.contains("双实例部署本身"), "无关清单必须含双实例部署（架构选择）");
        assertTrue(zh.contains("双视图解析隔离"), "无关清单必须含双视图（架构选择）");

        String en = read("README_en.md");
        assertTrue(en.contains("effective only with `level2Enabled=true`"),
                "英文必须标注 level2-gated 清单");
        assertTrue(en.contains("switch-independent"), "英文必须标注 switch-independent 清单");
        assertTrue(en.contains("forced loopback") && en.contains("dual-view resolution isolation"),
                "英文两清单抽查项必须在位");
    }
}
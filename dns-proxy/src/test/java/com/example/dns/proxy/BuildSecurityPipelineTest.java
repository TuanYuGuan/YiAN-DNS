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
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.yaml.snakeyaml.Yaml;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-14 / P1-10：供应链安全构建管线校验（防漂移锁定，纯配置断言零运行时行为）。
 *
 * <p>三重锁定：① pom 的 security-scan 插件声明<b>只能出现在 profile 内</b>，
 * 顶层默认构建生命周期绝不含 dependency-check/cyclonedx（fat jar 不引入
 * build-time 工具的结构性保证，与实测 14,238 条目基线对比互为印证）；
 * ② workflow YAML 可解析、触发与归档口径齐备、凭据仅 secrets 引用（零明文）；
 * ③ 豁免文件良构且<b>默认零条目</b>（全量阻断基线）。</p>
 */
class BuildSecurityPipelineTest {

    private static final List<String> SCAN_PLUGINS =
            List.of("dependency-check-maven", "cyclonedx-maven-plugin");

    private static Path repoFile(String relative) {
        Path direct = Path.of(relative);
        return Files.exists(direct) ? direct : Path.of("..", relative);
    }

    /**
     * 定位仓库根 pom.xml（surefire cwd=dns-proxy 模块目录——"pom.xml" 命中的
     * 是本模块 POM，其 parent 块同样引用 dns-parent，必须用根 POM 独有的
     * {@code <packaging>pom</packaging>} + dns-parent 双特征甄别）。
     */
    private static Path rootPom() throws Exception {
        for (Path candidate : List.of(Path.of("pom.xml"), Path.of("..", "pom.xml"),
                Path.of("..", "..", "pom.xml"))) {
            if (!Files.exists(candidate)) {
                continue;
            }
            String text = Files.readString(candidate);
            if (text.contains("<packaging>pom</packaging>")
                    && text.contains("<artifactId>dns-parent</artifactId>")) {
                return candidate;
            }
        }
        throw new AssertionError("未找到根 pom.xml（dns-parent）");
    }

    private static Document parseXml(Path file) throws Exception {
        assertTrue(Files.exists(file), "文件必须存在: " + file.toAbsolutePath());
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(false);
        try (InputStream in = Files.newInputStream(file)) {
            return factory.newDocumentBuilder().parse(in);
        }
    }

    private static List<Element> childElements(Element parent, String tag) {
        List<Element> out = new ArrayList<>();
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node.getNodeType() == Node.ELEMENT_NODE && node.getNodeName().equals(tag)) {
                out.add((Element) node);
            }
        }
        return out;
    }

    private static List<String> artifactIdsOfPlugins(Element buildContainer) {
        List<String> ids = new ArrayList<>();
        for (Element plugins : childElements(buildContainer, "plugins")) {
            for (Element plugin : childElements(plugins, "plugin")) {
                List<Element> idsNodes = childElements(plugin, "artifactId");
                if (!idsNodes.isEmpty()) {
                    ids.add(idsNodes.get(0).getTextContent().trim());
                }
            }
        }
        return ids;
    }

    // ===================== ① pom：profile 隔离结构锁定 =====================

    @Test
    @DisplayName("pom：安全插件只存在于 security-scan profile，顶层默认构建零引用")
    void securityPluginsConfinedToProfile() throws Exception {
        Document doc = parseXml(rootPom());
        Element project = doc.getDocumentElement();
        assertEquals("project", project.getNodeName());

        // 顶层 build/plugins：绝不允许出现扫描插件（默认 lifecycle 不受本轮影响的结构证明）
        List<Element> builds = new ArrayList<>();
        NodeList projectChildren = project.getChildNodes();
        for (int i = 0; i < projectChildren.getLength(); i++) {
            Node node = projectChildren.item(i);
            if (node.getNodeType() == Node.ELEMENT_NODE && node.getNodeName().equals("build")) {
                builds.add((Element) node);
            }
        }
        assertEquals(1, builds.size(), "顶层必须有且仅有一个 build 段");
        List<String> defaultPlugins = artifactIdsOfPlugins(builds.get(0));
        for (String banned : SCAN_PLUGINS) {
            assertFalse(defaultPlugins.contains(banned),
                    "默认构建生命周期混入扫描插件（fat jar 漂移风险）: " + banned);
        }

        // security-scan profile：两插件均在位且版本精确锁定
        Element scanProfile = null;
        for (Element profiles : childElements(project, "profiles")) {
            for (Element profile : childElements(profiles, "profile")) {
                List<Element> idNodes = childElements(profile, "id");
                if (!idNodes.isEmpty() && "security-scan".equals(idNodes.get(0).getTextContent().trim())) {
                    scanProfile = profile;
                }
            }
        }
        assertNotNull(scanProfile, "security-scan profile 必须存在");
        List<String> profilePlugins = new ArrayList<>();
        for (Element profileBuild : childElements(scanProfile, "build")) {
            profilePlugins.addAll(artifactIdsOfPlugins(profileBuild));
        }
        assertTrue(profilePlugins.containsAll(SCAN_PLUGINS),
                "profile 必须同时含 dependency-check 与 cyclonedx: " + profilePlugins);

        // 版本锁定红线：profile properties 内版本为精确数字点分（无 SNAPSHOT/RANGE/LATEST；
        // DOM 直读 childElements——getTextContent() 只还原文本、不含标签，禁用字符串索引找尖括号）
        Pattern exact = Pattern.compile("\\d+(\\.\\d+)*");
        List<Element> propertiesNodes = childElements(scanProfile, "properties");
        assertFalse(propertiesNodes.isEmpty(), "security-scan profile 必须有 properties 段");
        Element propsEl = propertiesNodes.get(0);
        for (String token : List.of("dependency-check.version", "cyclonedx.version")) {
            List<Element> versionNodes = childElements(propsEl, token);
            assertFalse(versionNodes.isEmpty(), "缺少版本属性: " + token);
            String value = versionNodes.get(0).getTextContent().trim();
            assertTrue(exact.matcher(value).matches(),
                    token + " 必须精确版本，实际 " + value);
        }
    }

    // ===================== ② workflow：语法 + 触发 + 零明文凭据 =====================

    @Test
    @SuppressWarnings("unchecked")
    @DisplayName("workflow YAML：结构可解析、四类触发齐备、profile 命令在位、凭据仅 secrets 引用")
    void workflowParsesAndGatesCorrectly() throws Exception {
        Path wf = repoFile(".github/workflows/security-scan.yml");
        assertTrue(Files.exists(wf), "workflow 必须存在: " + wf.toAbsolutePath());
        String raw = Files.readString(wf);
        assertFalse(raw.contains("\t"), "YAML 禁止制表符缩进");
        Map<String, Object> doc;
        try (InputStream in = Files.newInputStream(wf)) {
            doc = new Yaml().load(in);
        }
        assertEquals("security-scan", doc.get("name"));
        // YAML 1.1 会把 on: 解析为布尔 true（snakeyaml 行为，与 pyyaml 同）
        Object triggers = doc.containsKey("on") ? doc.get("on") : doc.get(Boolean.TRUE);
        assertTrue(triggers instanceof Map, "on 触发段缺失");
        Map<String, Object> on = (Map<String, Object>) triggers;
        for (String kind : List.of("push", "pull_request", "schedule", "workflow_dispatch")) {
            assertTrue(on.containsKey(kind), "缺少触发器: " + kind);
        }

        Map<String, Object> jobs = (Map<String, Object>) doc.get("jobs");
        assertNotNull(jobs);
        Map<String, Object> job = (Map<String, Object>) jobs.values().iterator().next();
        List<Map<String, Object>> steps = (List<Map<String, Object>>) job.get("steps");
        StringBuilder script = new StringBuilder();
        for (Map<String, Object> step : steps) {
            script.append(String.valueOf(step.getOrDefault("name", "")))
                    .append(String.valueOf(step.getOrDefault("run", "")))
                    .append(String.valueOf(step.getOrDefault("uses", ""))).append('\n');
        }
        String joined = script.toString();
        assertTrue(joined.contains("-Psecurity-scan"), "必须激活 security-scan profile");
        assertTrue(joined.contains("upload-artifact"), "必须有报告/SBOM 归档步骤");
        assertTrue(Pattern.compile("retention-days:\\s*30").matcher(raw).find(),
                "artifact 保留 30 天口径");
        assertTrue(joined.contains("setup-java") || joined.contains("java-version"),
                "必须锁定 JDK 21 构建环境");
        assertTrue(joined.contains("21"), "Java 版本 21");

        // 凭据红线：所有 API key/token 引用必须经 secrets 表达式，无硬编码字面量
        Pattern secretRef = Pattern.compile("(?i)(api[_-]?key|token|password)\\S*\\n?\\s*[:=]\\s*(.+)");
        var matcher = secretRef.matcher(raw);
        while (matcher.find()) {
            String value = matcher.group(2).trim();
            assertTrue(value.startsWith("${{") || value.startsWith("$NVD")
                            || value.startsWith("$") || value.endsWith("#"),
                    "workflow 出现非 secrets 引用的凭据形态: " + matcher.group(1) + "=" + value);
        }
        assertTrue(raw.contains("secrets.NVD_API_KEY"),
                "NVD key 必须经 GitHub Secrets 注入（可为空值降级）");
    }

    // ===================== ③ 豁免文件：良构 + 默认零条目 =====================

    @Test
    @DisplayName("豁免文件：XML 良构、默认零 suppress——未知高危默认阻断（fail-closed）")
    void suppressionsFileDefaultsEmpty() throws Exception {
        Document doc = parseXml(repoFile("dependency-check-suppressions.xml"));
        assertEquals("suppressions", doc.getDocumentElement().getNodeName());
        List<Element> suppress = childElements(doc.getDocumentElement(), "suppress");
        assertEquals(0, suppress.size(),
                "默认必须零豁免（新增豁免须走审批记录，见 README 供应链段落）");
    }
}
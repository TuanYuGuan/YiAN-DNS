package com.example.dns.web;

import com.example.dns.filter.parse.RuleParser;
import com.example.dns.filter.rule.FilterRule;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Web 管理端动态规则服务：RuleParser 解析 AdGuard/hosts 语法，双列表分组维护，
 * TSV 文件持久化（group|ruleText），变更后回调装配方提供的引擎重建钩子。
 */
public final class RuleService {

    public static final String GROUP_BLOCKLIST = "blocklist";
    public static final String GROUP_ALLOWLIST = "allowlist";

    private final Path rulesFile;
    private final List<FilterRule> blockRules = new CopyOnWriteArrayList<>();
    private final List<FilterRule> allowRules = new CopyOnWriteArrayList<>();
    private volatile Runnable changeListener;

    public RuleService(Path rulesFile) throws IOException {
        this.rulesFile = rulesFile.toAbsolutePath();
        Path parent = this.rulesFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        if (Files.exists(this.rulesFile)) {
            for (String line : Files.readAllLines(this.rulesFile, StandardCharsets.UTF_8)) {
                loadLine(line);
            }
        }
    }

    public synchronized com.example.dns.web.dto.RuleResponse add(String content, String group) {
        String normalizedGroup = normalizeGroup(group);
        if (content == null || content.isBlank()) {
            return new com.example.dns.web.dto.RuleResponse(false, normalizedGroup,
                    0, blockRules.size(), allowRules.size(), "规则内容不能为空");
        }
        List<FilterRule> parsed = RuleParser.parseList(content, "web-api");
        if (parsed.isEmpty()) {
            return new com.example.dns.web.dto.RuleResponse(false, normalizedGroup,
                    0, blockRules.size(), allowRules.size(), "规则解析失败：无有效规则行");
        }
        List<FilterRule> target = GROUP_ALLOWLIST.equals(normalizedGroup) ? allowRules : blockRules;
        target.addAll(parsed);
        persist(content, normalizedGroup);
        Runnable listener = changeListener;
        if (listener != null) {
            listener.run();
        }
        return new com.example.dns.web.dto.RuleResponse(true, normalizedGroup,
                parsed.size(), blockRules.size(), allowRules.size(), "规则已生效");
    }

    public List<FilterRule> blockRules() {
        return List.copyOf(blockRules);
    }

    public List<FilterRule> allowRules() {
        return List.copyOf(allowRules);
    }

    public void onChange(Runnable listener) {
        this.changeListener = listener;
    }

    public Path rulesFile() {
        return rulesFile;
    }

    private void loadLine(String line) {
        if (line == null || line.isBlank() || line.startsWith("#")) {
            return;
        }
        int sep = line.indexOf('|');
        if (sep <= 0) {
            return;
        }
        String group = line.substring(0, sep);
        String ruleText = line.substring(sep + 1);
        List<FilterRule> parsedRules = RuleParser.parse(ruleText, rulesFile.getFileName().toString(), 0);
        for (FilterRule rule : parsedRules) {
            if (GROUP_ALLOWLIST.equals(group)) {
                allowRules.add(rule);
            } else {
                blockRules.add(rule);
            }
        }
    }

    private void persist(String content, String group) {
        try {
            StringBuilder sb = new StringBuilder();
            for (String line : content.split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                sb.append(group).append('|').append(trimmed).append('\n');
            }
            if (sb.length() > 0) {
                Files.writeString(rulesFile, sb.toString(), StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            }
        } catch (IOException e) {
            throw new IllegalStateException("规则文件写入失败: " + rulesFile, e);
        }
    }

    private static String normalizeGroup(String group) {
        String g = group == null ? "" : group.trim().toLowerCase(Locale.ROOT);
        return GROUP_ALLOWLIST.equals(g) ? GROUP_ALLOWLIST : GROUP_BLOCKLIST;
    }
}
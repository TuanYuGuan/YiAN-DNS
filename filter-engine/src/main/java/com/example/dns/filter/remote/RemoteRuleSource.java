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

package com.example.dns.filter.remote;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Objects;

/**
 * 远程规则源定义。
 *
 * @param id              稳定标识（由调用方生成并持久化）
 * @param name            展示名称（为空时自动取 URL 文件名或主机名）
 * @param url             HTTP/HTTPS 地址
 * @param group           目标组：blocklist / allowlist / rewrite
 * @param intervalSeconds 刷新间隔，最小 60 秒
 * @param enabled         是否参与定时刷新
 */
public record RemoteRuleSource(String id, String name, String url, String group,
                               int intervalSeconds, boolean enabled) {

    public static final int MIN_INTERVAL_SECONDS = 60;

    /** 兼容旧 5 参调用：名称自动从 URL 推导。 */
    public RemoteRuleSource(String id, String url, String group,
                            int intervalSeconds, boolean enabled) {
        this(id, null, url, group, intervalSeconds, enabled);
    }

    public RemoteRuleSource {
        id = requireText(id, "id");
        url = requireText(url, "url");
        group = normalizeGroup(group);
        intervalSeconds = Math.max(MIN_INTERVAL_SECONDS, intervalSeconds);
        URI uri = parseHttpUri(url);
        url = uri.toString();
        name = name == null || name.isBlank() ? defaultName(uri) : name.trim();
        if (name.length() > 120) {
            name = name.substring(0, 120);
        }
    }

    public URI uri() {
        return parseHttpUri(url);
    }

    public static String normalizeGroup(String group) {
        String g = group == null ? "" : group.trim().toLowerCase(Locale.ROOT);
        return switch (g) {
            case "allowlist", "allow", "white" -> "allowlist";
            case "rewrite", "rewrites" -> "rewrite";
            default -> "blocklist";
        };
    }

    private static URI parseHttpUri(String url) {
        try {
            URI uri = new URI(url);
            String scheme = uri.getScheme();
            if (scheme == null || !(scheme.equalsIgnoreCase("http")
                    || scheme.equalsIgnoreCase("https"))) {
                throw new IllegalArgumentException("远程规则地址仅支持 http/https: " + url);
            }
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                throw new IllegalArgumentException("远程规则地址缺少主机名: " + url);
            }
            return uri;
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("非法的远程规则地址: " + url, e);
        }
    }

    private static String defaultName(URI uri) {
        String path = uri.getPath();
        if (path != null && !path.isBlank()) {
            String[] segments = path.split("/");
            for (int i = segments.length - 1; i >= 0; i--) {
                if (!segments[i].isBlank()) {
                    return segments[i];
                }
            }
        }
        return uri.getHost();
    }

    private static String requireText(String value, String field) {
        Objects.requireNonNull(value, field);
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(field + " 不能为空");
        }
        return trimmed;
    }
}
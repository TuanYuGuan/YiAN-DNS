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

package com.example.dns.plugin;

import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.ServiceLoader;
import java.util.stream.Stream;

/**
 * 启动期插件装载器：扫描 classpath 与 plugins/ 目录，
 * 通过 ServiceLoader 装载 {@link DnsPlugin} 实现，按扩展点接口分类。
 * 仅在启动时装载一次，不支持运行期热加载/卸载。
 */
public final class PluginLoader {

    public static final String DEFAULT_PLUGIN_DIR = "plugins";

    private PluginLoader() {
    }

    public static List<DnsPlugin> loadFromClasspath() {
        return loadFromClasspath(Thread.currentThread().getContextClassLoader());
    }

    public static List<DnsPlugin> loadFromClasspath(ClassLoader classLoader) {
        List<DnsPlugin> plugins = new ArrayList<>();
        for (DnsPlugin plugin : ServiceLoader.load(DnsPlugin.class, classLoader)) {
            plugins.add(plugin);
        }
        return plugins;
    }

    public static List<DnsPlugin> loadFromDirectory(Path directory) throws IOException {
        List<DnsPlugin> plugins = new ArrayList<>();
        if (directory == null || !Files.isDirectory(directory)) {
            return plugins;
        }
        List<URL> jarUrls = new ArrayList<>();
        try (Stream<Path> entries = Files.list(directory)) {
            entries.filter(p -> p.getFileName().toString().endsWith(".jar"))
                    .forEach(p -> {
                        try {
                            jarUrls.add(p.toUri().toURL());
                        } catch (MalformedURLException e) {
                            throw new IllegalStateException("非法插件 jar 路径: " + p, e);
                        }
                    });
        }
        if (jarUrls.isEmpty()) {
            return plugins;
        }
        URLClassLoader pluginClassLoader =
                new URLClassLoader(jarUrls.toArray(URL[]::new), PluginLoader.class.getClassLoader());
        for (DnsPlugin plugin : ServiceLoader.load(DnsPlugin.class, pluginClassLoader)) {
            plugins.add(plugin);
        }
        return plugins;
    }

    public static List<DnsPlugin> loadAll() throws IOException {
        List<DnsPlugin> all = new ArrayList<>(loadFromClasspath());
        all.addAll(loadFromDirectory(Path.of(DEFAULT_PLUGIN_DIR)));
        return all;
    }

    public static <T extends DnsPlugin> List<T> ofType(List<DnsPlugin> plugins, Class<T> type) {
        List<T> matched = new ArrayList<>();
        for (DnsPlugin plugin : plugins) {
            if (type.isInstance(plugin)) {
                matched.add(type.cast(plugin));
            }
        }
        return matched;
    }

    public static void startAll(List<DnsPlugin> plugins, PluginContext context) {
        for (DnsPlugin plugin : plugins) {
            plugin.start(context);
        }
    }

    public static void stopAll(List<DnsPlugin> plugins) {
        for (int i = plugins.size() - 1; i >= 0; i--) {
            plugins.get(i).stop();
        }
    }
}
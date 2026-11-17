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

package com.example.dns.proxy;

import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Jar 定位与数据目录解析（跨平台，无盘符/换行符/平台假设）：
 * 相对路径以 Jar 包所在目录为基准；IDE/classpath 运行时回退到进程工作目录。
 */
public final class AppPaths {

    private AppPaths() {
    }

    /** Jar 所在目录；打包运行取 jar 父目录，classpath 运行取 classes 目录所在处。 */
    public static Path jarDirectory() {
        try {
            Path location = Path.of(AppPaths.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI());
            return Files.isRegularFile(location) ? location.getParent() : location;
        } catch (URISyntaxException | RuntimeException e) {
            return Path.of("").toAbsolutePath();
        }
    }

    /**
     * 解析数据根目录：配置为空默认 "data"；
     * 相对路径基于 jarDirectory 解析，绝对路径直接使用。
     */
    public static Path resolveDataDir(String configured) {
        String value = configured == null || configured.isBlank() ? "data" : configured.trim();
        Path path = Path.of(value);
        return path.isAbsolute() ? path.normalize() : jarDirectory().resolve(path).normalize();
    }

    /** 解析查询日志目录：queryLogPath 为绝对路径直接用，否则相对 dataDir。 */
    public static Path resolveQueryLogDir(Path dataDir, String queryLogPath) {
        String value = queryLogPath == null || queryLogPath.isBlank() ? "querylog" : queryLogPath.trim();
        Path path = Path.of(value);
        return path.isAbsolute() ? path.normalize() : dataDir.resolve(path).normalize();
    }
}
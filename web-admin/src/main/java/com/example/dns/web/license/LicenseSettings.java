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

/**
 * 授权与遥测本地设置（不可变 Record）。
 *
 * <p>与通用配置树分离，持久化在 {@code data/license.json}：API Key 属敏感凭据，
 * 不进 {@code /api/config} 的读写回路径，避免明文回显与深合并误覆盖。
 * 遥测开关与「已告知」状态也复用本文件，全系统仅此一套遥测配置键。</p>
 *
 * @param apiKey             API Key（{@code yian} + 28 位），空串表示未绑定（社区版）
 * @param telemetryEnabled   是否允许遥测上报（社区版默认开、等保二级默认关）
 * @param telemetryNoticeSeen 首次登录隐私说明是否已告知并确认（按实例，默认 false）
 *
 * <p><b>线程安全</b>：不可变 Record。</p>
 */
public record LicenseSettings(String apiKey, boolean telemetryEnabled,
                              boolean telemetryNoticeSeen) {

    /** 兼容构造：未确认告知（旧调用点与存量配置读取）。 */
    public LicenseSettings(String apiKey, boolean telemetryEnabled) {
        this(apiKey, telemetryEnabled, false);
    }

    public LicenseSettings {
        apiKey = apiKey == null ? "" : apiKey.trim();
    }

    /** 默认设置（社区版口径）：未绑定、遥测开启、尚未告知。 */
    public static LicenseSettings defaults() {
        return defaults(false);
    }

    /**
     * 按合规等级生成默认设置：等保二级默认关闭遥测（数据最小化），其余默认开启。
     *
     * <p>仅用于 {@code license.json} 不存在/损坏或缺少 {@code telemetryEnabled} 键时；
     * 存量已显式写入的开关值一律尊重，不擅自打开/关闭。</p>
     */
    public static LicenseSettings defaults(boolean level2Enabled) {
        return new LicenseSettings("", !level2Enabled, false);
    }

    /** 是否已绑定 API Key（绑定后才可拉取官方源列表）。 */
    public boolean hasApiKey() {
        return !apiKey.isEmpty();
    }

    /** 对外展示用掩码：保留前 4 位与后 4 位，中间固定 8 个星号。 */
    public String maskedApiKey() {
        if (apiKey.isEmpty()) {
            return "";
        }
        if (apiKey.length() <= 8) {
            return "********";
        }
        return apiKey.substring(0, 4) + "********" + apiKey.substring(apiKey.length() - 4);
    }
}
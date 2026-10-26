package com.example.dns.config;

import java.io.IOException;

/**
 * 配置来源：一次读取返回整棵配置树。
 */
public interface ConfigSource {

    String name();

    ConfigNode load() throws IOException;
}
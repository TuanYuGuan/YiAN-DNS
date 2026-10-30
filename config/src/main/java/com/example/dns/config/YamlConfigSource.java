package com.example.dns.config;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.InputStream;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * YAML 配置来源：SnakeYAML SafeConstructor（禁用任意类型实例化），仅产出 Map/List/标量。
 */
public final class YamlConfigSource implements ConfigSource {

    private final String name;
    private final Path file;

    public YamlConfigSource(Path file) {
        this(file.getFileName().toString(), file);
    }

    public YamlConfigSource(String name, Path file) {
        this.name = name;
        this.file = file;
    }

    @Override
    public String name() {
        return name;
    }

    @Override
    public ConfigNode load() throws IOException {
        if (!Files.exists(file)) {
            return ConfigNode.empty();
        }
        try (InputStream in = Files.newInputStream(file)) {
            Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
            Object tree = yaml.load(in);
            if (tree == null) {
                return ConfigNode.empty();
            }
            if (!(tree instanceof Map<?, ?>)) {
                throw new ConfigFormatException("YAML 根节点必须是映射: " + file);
            }
            return ConfigNode.of(tree);
        } catch (ConfigFormatException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new ConfigFormatException("YAML 解析失败: " + file + " - " + ex.getMessage(), ex);
        }
    }
}
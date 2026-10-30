package com.example.dns.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;
import java.util.Objects;

/**
 * 配置写回：按目标文件扩展名输出 YAML/JSON，同目录临时文件 + 原子替换，避免写入中断产生半截配置。
 */
final class ConfigFileWriter {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private ConfigFileWriter() {
    }

    static void write(Path target, Map<String, Object> tree) throws IOException {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(tree, "tree");
        Path absolute = target.toAbsolutePath().normalize();
        Path parent = absolute.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        String content = isJson(absolute) ? toJson(tree) : toYaml(tree);
        Path temp = Files.createTempFile(parent, absolute.getFileName().toString(), ".tmp");
        try {
            Files.writeString(temp, content, StandardCharsets.UTF_8);
            try {
                Files.move(temp, absolute,
                        StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, absolute, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    private static boolean isJson(Path path) {
        String name = path.getFileName().toString().toLowerCase(java.util.Locale.ROOT);
        return name.endsWith(".json");
    }

    private static String toJson(Map<String, Object> tree) throws IOException {
        return MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(tree)
                + System.lineSeparator();
    }

    private static String toYaml(Map<String, Object> tree) {
        DumperOptions options = new DumperOptions();
        options.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
        options.setIndent(2);
        options.setPrettyFlow(true);
        options.setSplitLines(false);
        return new Yaml(options).dump(tree);
    }
}
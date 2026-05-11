package dev.dexfuscator;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.yaml.snakeyaml.Yaml;

public record DexfuscatorConfig(
        Profile profile,
        String seed,
        WatermarkConfig watermark,
        RenameConfig rename,
        StringsConfig strings,
        ControlFlowConfig controlFlow,
        DebugConfig debug,
        OutputConfig output) {

    public static DexfuscatorConfig defaults() {
        return new DexfuscatorConfig(
                Profile.SAFE,
                "auto",
                new WatermarkConfig(true, "Dex", "/home/opsex/Desktop/dexfuscator/watermark.txt"),
                new RenameConfig(true, List.of()),
                new StringsConfig(true),
                new ControlFlowConfig(true),
                new DebugConfig(true),
                new OutputConfig(false));
    }

    public static DexfuscatorConfig load(Path path) {
        if (!Files.isRegularFile(path)) {
            throw new DexfuscatorException("config file does not exist: " + path);
        }
        Map<String, Object> root;
        try (InputStream input = Files.newInputStream(path)) {
            Object loaded = new Yaml().load(input);
            if (loaded == null) {
                return defaults();
            }
            if (!(loaded instanceof Map<?, ?> map)) {
                throw new DexfuscatorException("config root must be a YAML map");
            }
            root = castMap(map);
        } catch (IOException e) {
            throw new DexfuscatorException("failed to read config: " + path, e);
        }

        DexfuscatorConfig base = defaults();
        return new DexfuscatorConfig(
                parseProfile(root.get("profile"), base.profile()),
                stringValue(root.get("seed"), base.seed()),
                parseWatermark(mapValue(root.get("watermark")), base.watermark()),
                parseRename(mapValue(root.get("rename")), base.rename()),
                parseStrings(mapValue(root.get("strings")), base.strings()),
                parseControlFlow(mapValue(root.get("controlFlow")), base.controlFlow()),
                parseDebug(mapValue(root.get("debug")), base.debug()),
                parseOutput(mapValue(root.get("output")), base.output()));
    }

    public DexfuscatorConfig withProfile(Profile nextProfile) {
        return new DexfuscatorConfig(nextProfile, seed, watermark, rename, strings, controlFlow, debug, output);
    }

    private static Profile parseProfile(Object value, Profile fallback) {
        return value == null ? fallback : Profile.parse(value.toString());
    }

    private static WatermarkConfig parseWatermark(Map<String, Object> map, WatermarkConfig fallback) {
        if (map == null) {
            return fallback;
        }
        return new WatermarkConfig(
                booleanValue(map.get("enabled"), fallback.enabled()),
                stringValue(map.get("owner"), fallback.owner()),
                stringValue(map.get("file"), fallback.file()));
    }

    private static RenameConfig parseRename(Map<String, Object> map, RenameConfig fallback) {
        if (map == null) {
            return fallback;
        }
        return new RenameConfig(booleanValue(map.get("enabled"), fallback.enabled()), stringList(map.get("keep")));
    }

    private static StringsConfig parseStrings(Map<String, Object> map, StringsConfig fallback) {
        return map == null ? fallback : new StringsConfig(booleanValue(map.get("enabled"), fallback.enabled()));
    }

    private static ControlFlowConfig parseControlFlow(Map<String, Object> map, ControlFlowConfig fallback) {
        return map == null ? fallback : new ControlFlowConfig(booleanValue(map.get("enabled"), fallback.enabled()));
    }

    private static DebugConfig parseDebug(Map<String, Object> map, DebugConfig fallback) {
        return map == null ? fallback : new DebugConfig(booleanValue(map.get("keepLineNumbers"), fallback.keepLineNumbers()));
    }

    private static OutputConfig parseOutput(Map<String, Object> map, OutputConfig fallback) {
        return map == null ? fallback : new OutputConfig(booleanValue(map.get("mappingFile"), fallback.mappingFile()));
    }

    private static Map<String, Object> mapValue(Object value) {
        if (value == null) {
            return null;
        }
        if (!(value instanceof Map<?, ?> map)) {
            throw new DexfuscatorException("expected YAML map but got " + value.getClass().getSimpleName());
        }
        return castMap(map);
    }

    private static Map<String, Object> castMap(Map<?, ?> map) {
        return map.entrySet().stream().collect(java.util.stream.Collectors.toMap(e -> e.getKey().toString(), Map.Entry::getValue));
    }

    private static boolean booleanValue(Object value, boolean fallback) {
        return value == null ? fallback : Boolean.parseBoolean(value.toString());
    }

    private static String stringValue(Object value, String fallback) {
        return value == null ? fallback : value.toString();
    }

    private static List<String> stringList(Object value) {
        if (value == null) {
            return List.of();
        }
        if (!(value instanceof Iterable<?> iterable)) {
            throw new DexfuscatorException("expected YAML list");
        }
        List<String> values = new ArrayList<>();
        for (Object item : iterable) {
            values.add(item.toString());
        }
        return List.copyOf(values);
    }

    public record WatermarkConfig(boolean enabled, String owner, String file) {
    }

    public record RenameConfig(boolean enabled, List<String> keep) {
    }

    public record StringsConfig(boolean enabled) {
    }

    public record ControlFlowConfig(boolean enabled) {
    }

    public record DebugConfig(boolean keepLineNumbers) {
    }

    public record OutputConfig(boolean mappingFile) {
    }
}

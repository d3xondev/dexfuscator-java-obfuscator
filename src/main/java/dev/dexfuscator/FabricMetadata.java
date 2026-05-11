package dev.dexfuscator;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.jar.Manifest;

final class FabricMetadata {
    private final Set<String> entrypointClasses = new LinkedHashSet<>();
    private final Set<String> mixinConfigResources = new LinkedHashSet<>();
    private final Set<String> mixinClasses = new LinkedHashSet<>();
    private final Set<String> preservedResources = new LinkedHashSet<>();

    static FabricMetadata analyze(JarContent jar) {
        FabricMetadata metadata = new FabricMetadata();
        metadata.preservedResources.add("fabric.mod.json");
        byte[] fabricJson = jar.get("fabric.mod.json");
        metadata.readManifestMainClass(jar);
        if (fabricJson == null) {
            return metadata;
        }

        JsonObject root = parseJsonObject("fabric.mod.json", fabricJson);
        metadata.readEntrypoints(root);
        metadata.readMixinConfigs(root);
        metadata.readAccessWidener(root);
        metadata.readMixinClasses(jar);
        return metadata;
    }

    Set<String> entrypointClasses() {
        return entrypointClasses;
    }

    Set<String> mixinConfigResources() {
        return mixinConfigResources;
    }

    Set<String> mixinClasses() {
        return mixinClasses;
    }

    boolean isPreservedResource(String name) {
        return preservedResources.contains(name)
                || mixinConfigResources.contains(name)
                || name.endsWith(".refmap.json")
                || name.equals("META-INF/MANIFEST.MF")
                || name.startsWith("META-INF/services/")
                || name.startsWith("META-INF/licenses/")
                || name.toLowerCase().contains("license")
                || name.toLowerCase().contains("readme");
    }

    private void readEntrypoints(JsonObject root) {
        JsonObject entrypoints = object(root.get("entrypoints"));
        if (entrypoints == null) {
            return;
        }
        for (JsonElement value : entrypoints.asMap().values()) {
            if (!value.isJsonArray()) {
                continue;
            }
            for (JsonElement element : value.getAsJsonArray()) {
                if (element.isJsonPrimitive()) {
                    addEntrypoint(element.getAsString());
                } else if (element.isJsonObject()) {
                    JsonElement adapter = element.getAsJsonObject().get("value");
                    if (adapter != null && adapter.isJsonPrimitive()) {
                        addEntrypoint(adapter.getAsString());
                    }
                }
            }
        }
    }

    private void readManifestMainClass(JarContent jar) {
        byte[] manifestBytes = jar.get("META-INF/MANIFEST.MF");
        if (manifestBytes == null) {
            return;
        }
        try {
            Manifest manifest = new Manifest(new ByteArrayInputStream(manifestBytes));
            String mainClass = manifest.getMainAttributes().getValue("Main-Class");
            if (mainClass != null && !mainClass.isBlank()) {
                entrypointClasses.add(mainClass.replace('.', '/'));
            }
        } catch (IOException e) {
            throw new DexfuscatorException("failed to parse META-INF/MANIFEST.MF", e);
        }
    }

    private void addEntrypoint(String value) {
        String className = value.contains("::") ? value.substring(0, value.indexOf("::")) : value;
        entrypointClasses.add(className.replace('.', '/'));
    }

    private void readMixinConfigs(JsonObject root) {
        JsonElement mixins = root.get("mixins");
        if (mixins == null) {
            return;
        }
        if (mixins.isJsonPrimitive()) {
            addMixinConfig(mixins.getAsString());
        } else if (mixins.isJsonArray()) {
            for (JsonElement element : mixins.getAsJsonArray()) {
                if (element.isJsonPrimitive()) {
                    addMixinConfig(element.getAsString());
                } else if (element.isJsonObject()) {
                    JsonElement config = element.getAsJsonObject().get("config");
                    if (config != null && config.isJsonPrimitive()) {
                        addMixinConfig(config.getAsString());
                    }
                }
            }
        }
    }

    private void addMixinConfig(String resource) {
        mixinConfigResources.add(resource);
        preservedResources.add(resource);
    }

    private void readAccessWidener(JsonObject root) {
        JsonElement accessWidener = root.get("accessWidener");
        if (accessWidener != null && accessWidener.isJsonPrimitive()) {
            preservedResources.add(accessWidener.getAsString());
        }
    }

    private void readMixinClasses(JarContent jar) {
        for (String resource : mixinConfigResources) {
            byte[] bytes = jar.get(resource);
            if (bytes == null) {
                continue;
            }
            JsonObject root = parseJsonObject(resource, bytes);
            String packageName = string(root.get("package"));
            addMixinArray(packageName, root.getAsJsonArray("mixins"));
            addMixinArray(packageName, root.getAsJsonArray("client"));
            addMixinArray(packageName, root.getAsJsonArray("server"));
            JsonElement refmap = root.get("refmap");
            if (refmap != null && refmap.isJsonPrimitive()) {
                preservedResources.add(refmap.getAsString());
            }
        }
    }

    private void addMixinArray(String packageName, JsonArray array) {
        if (array == null) {
            return;
        }
        for (JsonElement element : array) {
            if (!element.isJsonPrimitive()) {
                continue;
            }
            String className = element.getAsString();
            if (packageName != null && !packageName.isBlank() && !className.startsWith(packageName + ".")) {
                className = packageName + "." + className;
            }
            mixinClasses.add(className.replace('.', '/'));
        }
    }

    private static JsonObject parseJsonObject(String name, byte[] bytes) {
        try {
            JsonElement parsed = JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8));
            if (!parsed.isJsonObject()) {
                throw new DexfuscatorException(name + " must contain a JSON object");
            }
            return parsed.getAsJsonObject();
        } catch (RuntimeException e) {
            if (e instanceof DexfuscatorException dexfuscatorException) {
                throw dexfuscatorException;
            }
            throw new DexfuscatorException("failed to parse " + name, e);
        }
    }

    private static JsonObject object(JsonElement element) {
        return element != null && element.isJsonObject() ? element.getAsJsonObject() : null;
    }

    private static String string(JsonElement element) {
        return element != null && element.isJsonPrimitive() ? element.getAsString() : null;
    }
}

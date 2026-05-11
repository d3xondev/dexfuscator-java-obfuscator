package dev.dexfuscator;

import java.util.LinkedHashMap;
import java.util.Map;

final class JarContent {
    private final Map<String, byte[]> entries = new LinkedHashMap<>();

    void put(String name, byte[] bytes) {
        if (!name.endsWith("/")) {
            entries.put(name, bytes);
        }
    }

    byte[] get(String name) {
        return entries.get(name);
    }

    boolean contains(String name) {
        return entries.containsKey(name);
    }

    Map<String, byte[]> entries() {
        return entries;
    }
}

package dev.dexfuscator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

final class JarIO {
    private JarIO() {
    }

    static JarContent read(Path path) {
        if (!Files.isRegularFile(path)) {
            throw new DexfuscatorException("input jar does not exist: " + path);
        }
        JarContent content = new JarContent();
        try (JarFile jar = new JarFile(path.toFile())) {
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                jar.getInputStream(entry).transferTo(bytes);
                content.put(entry.getName(), bytes.toByteArray());
            }
        } catch (IOException e) {
            throw new DexfuscatorException("failed to read jar: " + path, e);
        }
        return content;
    }

    static void write(Path path, JarContent content) {
        try {
            Path parent = path.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            try (JarOutputStream output = new JarOutputStream(Files.newOutputStream(path))) {
                content.entries().entrySet().stream()
                        .sorted(Comparator.comparing(java.util.Map.Entry::getKey))
                        .forEach(entry -> writeEntry(output, entry.getKey(), entry.getValue()));
            }
        } catch (IOException e) {
            throw new DexfuscatorException("failed to write jar: " + path, e);
        }
    }

    private static void writeEntry(JarOutputStream output, String name, byte[] bytes) {
        try {
            JarEntry entry = new JarEntry(name);
            entry.setTime(0L);
            output.putNextEntry(entry);
            output.write(bytes);
            output.closeEntry();
        } catch (IOException e) {
            throw new DexfuscatorException("failed to write jar entry: " + name, e);
        }
    }
}

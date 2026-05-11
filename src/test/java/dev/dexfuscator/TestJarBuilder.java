package dev.dexfuscator;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import javax.tools.JavaCompiler;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;

final class TestJarBuilder {
    private final Path workDir;
    private final Map<String, String> sources = new LinkedHashMap<>();
    private final Map<String, String> resources = new LinkedHashMap<>();

    TestJarBuilder(Path workDir) {
        this.workDir = workDir;
    }

    TestJarBuilder source(String className, String source) {
        sources.put(className, source);
        return this;
    }

    TestJarBuilder resource(String name, String content) {
        resources.put(name, content);
        return this;
    }

    Path build(String name) throws IOException {
        Path classes = workDir.resolve("classes-" + name);
        Files.createDirectories(classes);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("JDK compiler is not available");
        }
        List<SimpleJavaFileObject> units = sources.entrySet().stream()
                .map(entry -> new SourceFile(entry.getKey(), entry.getValue()))
                .map(SimpleJavaFileObject.class::cast)
                .toList();
        int result = units.isEmpty() || compiler.getTask(
                        null,
                        null,
                        null,
                        List.of("--release", "21", "-d", classes.toString()),
                        null,
                        units)
                .call()
                ? 0
                : 1;
        if (result != 0) {
            throw new IllegalStateException("fixture compilation failed");
        }

        Path jar = workDir.resolve(name + ".jar");
        try (JarOutputStream output = new JarOutputStream(Files.newOutputStream(jar))) {
            if (Files.exists(classes)) {
                try (var stream = Files.walk(classes)) {
                    for (Path file : stream.filter(Files::isRegularFile).toList()) {
                        String entryName = classes.relativize(file).toString().replace('\\', '/');
                        output.putNextEntry(new JarEntry(entryName));
                        output.write(Files.readAllBytes(file));
                        output.closeEntry();
                    }
                }
            }
            for (Map.Entry<String, String> resource : resources.entrySet()) {
                output.putNextEntry(new JarEntry(resource.getKey()));
                output.write(resource.getValue().getBytes(StandardCharsets.UTF_8));
                output.closeEntry();
            }
        }
        return jar;
    }

    private static final class SourceFile extends SimpleJavaFileObject {
        private final String source;

        SourceFile(String className, String source) {
            super(URI.create("string:///" + className.replace('.', '/') + Kind.SOURCE.extension), Kind.SOURCE);
            this.source = source;
        }

        @Override
        public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return source;
        }
    }
}

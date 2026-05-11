package dev.dexfuscator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.jar.JarFile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class ObfuscationPipelineTest {
    @TempDir
    Path tempDir;

    @Test
    void renamesInternalClassAndEncryptsString() throws Exception {
        Path input = new TestJarBuilder(tempDir)
                .source("com.example.ModEntrypoint", """
                        package com.example;
                        public class ModEntrypoint {
                            public String call() {
                                return new com.example.internal.Secret().message();
                            }
                        }
                        """)
                .source("com.example.internal.Secret", """
                        package com.example.internal;
                        public class Secret {
                            private static final String STATIC_SECRET = "https://discord.com/api/webhooks/example-token";
                            private String hidden = "super secret message";
                            public String message() {
                                return hidden + STATIC_SECRET;
                            }
                        }
                        """)
                .resource("fabric.mod.json", """
                        {
                          "schemaVersion": 1,
                          "id": "fixture",
                          "version": "1.0.0",
                          "entrypoints": { "main": ["com.example.ModEntrypoint"] }
                        }
                        """)
                .build("input");

        Path output = tempDir.resolve("out.jar");
        Path watermark = tempDir.resolve("watermark.txt");
        Files.writeString(watermark, "DEX WATERMARK TEST");
        DexfuscatorConfig config = DexfuscatorConfig.load(writeConfig(watermark));
        ObfuscationReport report = new ObfuscationPipeline().run(input, output, config);

        assertEquals(2, report.classCount());
        assertEquals(1, report.renamedClassCount());
        assertTrue(report.encryptedStringCount() > 0);
        try (JarFile jar = new JarFile(output.toFile())) {
            assertNotNull(jar.getEntry("fabric.mod.json"));
            assertNotNull(jar.getEntry("META-INF/.dexfuscator"));
            assertNotNull(jar.getEntry("META-INF/.dexfuscator.watermark"));
            String watermarkText = new String(
                    jar.getInputStream(jar.getEntry("META-INF/.dexfuscator.watermark")).readAllBytes(),
                    StandardCharsets.UTF_8);
            assertEquals("DEX WATERMARK TEST", watermarkText);
            assertNotNull(jar.getEntry("com/example/ModEntrypoint.class"));
            assertFalse(jar.stream().anyMatch(entry -> entry.getName().equals("com/example/internal/Secret.class")));
            byte[] allBytes = Files.readAllBytes(output);
            assertFalse(new String(allBytes, StandardCharsets.ISO_8859_1).contains("super secret message"));
            assertFalse(new String(allBytes, StandardCharsets.ISO_8859_1).contains("discord.com"));
            assertNotNull(jar.getEntry("dev/dexfuscator/runtime/StringVault.class"));
            assertTrue(jar.stream()
                    .filter(entry -> entry.getName().endsWith(".class"))
                    .map(entry -> readEntry(jar, entry))
                    .map(bytes -> new String(bytes, StandardCharsets.UTF_8))
                    .anyMatch(text -> text.contains("DEX WATERMARK TEST")));
        }
    }

    @Test
    void excludesMixinClassesAndResources() throws Exception {
        Path input = new TestJarBuilder(tempDir)
                .source("com.example.ModEntrypoint", """
                        package com.example;
                        public class ModEntrypoint {}
                        """)
                .source("com.example.mixin.TargetMixin", """
                        package com.example.mixin;
                        public class TargetMixin {
                            private String value = "do not touch mixin string";
                        }
                        """)
                .resource("fabric.mod.json", """
                        {
                          "schemaVersion": 1,
                          "id": "fixture",
                          "version": "1.0.0",
                          "entrypoints": { "main": ["com.example.ModEntrypoint"] },
                          "mixins": ["fixture.mixins.json"]
                        }
                        """)
                .resource("fixture.mixins.json", """
                        {
                          "required": true,
                          "package": "com.example.mixin",
                          "mixins": ["TargetMixin"],
                          "refmap": "fixture.refmap.json"
                        }
                        """)
                .resource("fixture.refmap.json", "{}")
                .build("mixin-input");

        Path output = tempDir.resolve("mixin-out.jar");
        new ObfuscationPipeline().run(input, output, DexfuscatorConfig.defaults());

        try (JarFile jar = new JarFile(output.toFile())) {
            assertNotNull(jar.getEntry("fixture.mixins.json"));
            assertNotNull(jar.getEntry("fixture.refmap.json"));
            assertNotNull(jar.getEntry("com/example/mixin/TargetMixin.class"));
            byte[] mixinBytes = jar.getInputStream(jar.getEntry("com/example/mixin/TargetMixin.class")).readAllBytes();
            assertTrue(new String(mixinBytes, StandardCharsets.ISO_8859_1).contains("do not touch mixin string"));
        }
    }

    @Test
    void excludesMixinClassesInSubpackages() throws Exception {
        Path input = new TestJarBuilder(tempDir)
                .source("com.example.ModEntrypoint", """
                        package com.example;
                        public class ModEntrypoint {}
                        """)
                .source("com.example.mixin.accessor.TargetAccessor", """
                        package com.example.mixin.accessor;
                        public class TargetAccessor {
                            private String value = "do not rename subpackage mixin";
                        }
                        """)
                .resource("fabric.mod.json", """
                        {
                          "schemaVersion": 1,
                          "id": "fixture",
                          "version": "1.0.0",
                          "entrypoints": { "main": ["com.example.ModEntrypoint"] },
                          "mixins": ["fixture.mixins.json"]
                        }
                        """)
                .resource("fixture.mixins.json", """
                        {
                          "required": true,
                          "package": "com.example.mixin",
                          "mixins": ["accessor.TargetAccessor"]
                        }
                        """)
                .build("mixin-subpackage-input");

        Path output = tempDir.resolve("mixin-subpackage-out.jar");
        new ObfuscationPipeline().run(input, output, DexfuscatorConfig.defaults().withProfile(Profile.AGGRESSIVE));

        try (JarFile jar = new JarFile(output.toFile())) {
            assertNotNull(jar.getEntry("com/example/mixin/accessor/TargetAccessor.class"));
        }
    }

    @Test
    void hiddenInvocationCastsObjectReturnsBeforeFieldAccess() throws Exception {
        Path input = new TestJarBuilder(tempDir)
                .source("com.example.ModEntrypoint", """
                        package com.example;
                        public class ModEntrypoint {
                            public String call() {
                                return net.minecraft.FakeClient.getInstance().name;
                            }
                        }
                        """)
                .source("net.minecraft.FakeClient", """
                        package net.minecraft;
                        public class FakeClient {
                            public String name = "client";
                            public static FakeClient getInstance() {
                                return new FakeClient();
                            }
                        }
                        """)
                .resource("fabric.mod.json", """
                        {
                          "schemaVersion": 1,
                          "id": "fixture",
                          "version": "1.0.0",
                          "entrypoints": { "main": ["com.example.ModEntrypoint"] }
                        }
                        """)
                .build("hidden-object-return-input");

        Path output = tempDir.resolve("hidden-object-return-out.jar");
        new ObfuscationPipeline().run(input, output, DexfuscatorConfig.defaults().withProfile(Profile.AGGRESSIVE));

        try (JarFile jar = new JarFile(output.toFile())) {
            assertNotNull(jar.getEntry("x/y/D1.class"));
        }
    }

    @Test
    void aggressiveProfileDoesNotAddIllegalMembersToInterfaces() throws Exception {
        Path input = new TestJarBuilder(tempDir)
                .source("com.example.InjectedApi", """
                        package com.example;
                        public interface InjectedApi {
                            String LABEL = "interface constant";
                            default String label() {
                                return LABEL;
                            }
                        }
                        """)
                .resource("fabric.mod.json", """
                        {
                          "schemaVersion": 1,
                          "id": "fixture",
                          "version": "1.0.0"
                        }
                        """)
                .build("interface-input");

        Path output = tempDir.resolve("interface-out.jar");
        new ObfuscationPipeline().run(input, output, DexfuscatorConfig.defaults().withProfile(Profile.AGGRESSIVE));

        try (JarFile jar = new JarFile(output.toFile());
                URLClassLoader loader = new URLClassLoader(new URL[] { output.toUri().toURL() }, null)) {
            String className = jar.stream()
                    .filter(entry -> entry.getName().endsWith(".class"))
                    .filter(entry -> !entry.getName().startsWith("x/y/"))
                    .findFirst()
                    .orElseThrow()
                    .getName()
                    .replace('/', '.')
                    .replace(".class", "");
            assertTrue(Class.forName(className, false, loader).isInterface());
        }
    }

    @Test
    void frameComputationKeepsSharedExceptionHandlerThrowableType() throws Exception {
        Path input = new TestJarBuilder(tempDir)
                .source("com.example.ReflectiveRegistry", """
                        package com.example;
                        import java.lang.reflect.Method;
                        public class ReflectiveRegistry {
                            private static void mayThrow() throws NoSuchMethodException, IllegalAccessException {
                            }
                            public void register(Class<?> owner) {
                                for (Method method : owner.getDeclaredMethods()) {
                                    try {
                                        mayThrow();
                                    } catch (NoSuchMethodException | IllegalAccessException e) {
                                        throw new RuntimeException("failed " + method.getName(), e);
                                    }
                                }
                            }
                        }
                        """)
                .resource("fabric.mod.json", """
                        {
                          "schemaVersion": 1,
                          "id": "fixture",
                          "version": "1.0.0"
                        }
                        """)
                .build("shared-handler-input");

        Path output = tempDir.resolve("shared-handler-out.jar");
        new ObfuscationPipeline().run(input, output, DexfuscatorConfig.defaults().withProfile(Profile.AGGRESSIVE));

        try (JarFile jar = new JarFile(output.toFile());
                URLClassLoader loader = new URLClassLoader(new URL[] { output.toUri().toURL() }, null)) {
            String className = jar.stream()
                    .filter(entry -> entry.getName().endsWith(".class"))
                    .filter(entry -> !entry.getName().startsWith("x/y/"))
                    .findFirst()
                    .orElseThrow()
                    .getName()
                    .replace('/', '.')
                    .replace(".class", "");
            assertNotNull(Class.forName(className, false, loader));
        }
    }

    @Test
    void frameComputationUsesProvidedDependencyHierarchy() {
        SafeClassWriter writer = new SafeClassWriter(0, Map.of(
                "io/netty/handler/proxy/ProxyHandler",
                new SafeClassWriter.ClassInfo("java/lang/Object", List.of(), false),
                "io/netty/handler/proxy/Socks4ProxyHandler",
                new SafeClassWriter.ClassInfo("io/netty/handler/proxy/ProxyHandler", List.of(), false),
                "io/netty/handler/proxy/Socks5ProxyHandler",
                new SafeClassWriter.ClassInfo("io/netty/handler/proxy/ProxyHandler", List.of(), false),
                "io/netty/handler/proxy/HttpProxyHandler",
                new SafeClassWriter.ClassInfo("io/netty/handler/proxy/ProxyHandler", List.of(), false)));

        assertEquals(
                "io/netty/handler/proxy/ProxyHandler",
                writer.getCommonSuperClass(
                        "io/netty/handler/proxy/Socks4ProxyHandler",
                        "io/netty/handler/proxy/Socks5ProxyHandler"));
        assertEquals(
                "io/netty/handler/proxy/ProxyHandler",
                writer.getCommonSuperClass(
                        "io/netty/handler/proxy/Socks4ProxyHandler",
                        "io/netty/handler/proxy/HttpProxyHandler"));
    }

    private Path writeConfig(Path watermark) throws Exception {
        Path config = tempDir.resolve("dexfuscator.yml");
        Files.writeString(config, """
                watermark:
                  enabled: true
                  owner: Dex
                  file: "%s"
                """.formatted(watermark.toString().replace("\\", "\\\\")));
        return config;
    }

    private static byte[] readEntry(JarFile jar, java.util.jar.JarEntry entry) {
        try {
            return jar.getInputStream(entry).readAllBytes();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }
}

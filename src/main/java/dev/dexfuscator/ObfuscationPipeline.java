package dev.dexfuscator;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarInputStream;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.tree.ClassNode;

public final class ObfuscationPipeline {
    public ObfuscationReport run(Path inputJar, Path outputJar, DexfuscatorConfig config) {
        if (inputJar.toAbsolutePath().normalize().equals(outputJar.toAbsolutePath().normalize())) {
            throw new DexfuscatorException("input and output jar must be different paths");
        }

        JarContent input = JarIO.read(inputJar);
        FabricMetadata metadata = FabricMetadata.analyze(input);
        Map<String, ClassNode> classes = readClasses(input);
        Map<String, SafeClassWriter.ClassInfo> hierarchy = readHierarchy(input, classes);
        MappingPlan mappings = MappingPlan.create(classes, metadata, config);
        if (config.profile() == Profile.AGGRESSIVE) {
            mappings.addClassMapping(StringEncryptionTransformer.VAULT_CLASS, "x/y/D0");
            mappings.addClassMapping(InvocationHiderTransformer.VAULT_CLASS, "x/y/D1");
        }
        WatermarkPayload watermarkPayload = Watermark.loadPayload(config);

        JarContent output = new JarContent();
        StringEncryptionTransformer strings = new StringEncryptionTransformer();
        InvocationHiderTransformer invocations = new InvocationHiderTransformer();
        ConcatRecipeTransformer concatRecipes = new ConcatRecipeTransformer();
        CharsetTransformer charsets = new CharsetTransformer();
        ControlFlowTransformer controlFlow = new ControlFlowTransformer();
        NoiseTransformer noise = new NoiseTransformer();
        MetadataStripper metadataStripper = new MetadataStripper();
        DebugInfoTransformer debug = new DebugInfoTransformer();
        BytecodeVerifier verifier = new BytecodeVerifier();
        DexRemapper remapper = new DexRemapper(mappings);

        for (Map.Entry<String, byte[]> entry : input.entries().entrySet()) {
            String name = entry.getKey();
            if (!name.endsWith(".class")) {
                output.put(name, remapResource(name, entry.getValue(), mappings));
                continue;
            }

            ClassNode node = classes.get(name.substring(0, name.length() - ".class".length()));
            if (node == null) {
                output.put(name, entry.getValue());
                continue;
            }
            boolean mixin = metadata.mixinClasses().contains(node.name);
            if (config.strings().enabled()) {
                for (org.objectweb.asm.tree.MethodNode method : node.methods) {
                    concatRecipes.transform(method, strings::emitDecryptCall);
                }
                charsets.transform(node, mixin, strings);
            }
            invocations.transform(node, mixin, config.profile());
            if (config.strings().enabled()) {
                strings.transform(node, mixin);
            }
            if (config.controlFlow().enabled()) {
                controlFlow.transform(node, mixin, config.profile());
                noise.transform(node, mixin, config.profile());
            }
            metadataStripper.stripObviousLibraryMetadata(node, config.profile());
            debug.transform(node, config.debug().keepLineNumbers());

            SafeClassWriter writer = new SafeClassWriter(SafeClassWriter.COMPUTE_FRAMES | SafeClassWriter.COMPUTE_MAXS, hierarchy);
            ClassRemapper classRemapper = new ClassRemapper(writer, remapper);
            node.accept(classRemapper);
            byte[] transformed = writer.toByteArray();
            boolean interfaceClass = (node.access & Opcodes.ACC_INTERFACE) != 0;
            if (config.watermark().enabled() && !mixin && !interfaceClass) {
                transformed = Watermark.addClassWatermark(transformed, watermarkPayload);
            }
            String mappedName = remapper.map(node.name) + ".class";
            verifier.verify(mappedName, transformed);
            output.put(mappedName, transformed);
        }

        if (config.output().mappingFile()) {
            output.put("META-INF/dexfuscator-mappings.txt", mappings.mappingText().getBytes(StandardCharsets.UTF_8));
        }
        if (strings.encryptedStrings() > 0 && !output.contains(StringEncryptionTransformer.VAULT_CLASS + ".class")) {
            byte[] vault = remapBundledClass(readBundledClass(StringEncryptionTransformer.VAULT_CLASS + ".class"), remapper);
            String mappedVault = remapper.map(StringEncryptionTransformer.VAULT_CLASS) + ".class";
            verifier.verify(mappedVault, vault);
            output.put(mappedVault, vault);
        }
        if (invocations.hiddenInvocations() > 0 && !output.contains(InvocationHiderTransformer.VAULT_CLASS + ".class")) {
            byte[] vault = remapBundledClass(readBundledClass(InvocationHiderTransformer.VAULT_CLASS + ".class"), remapper);
            String mappedVault = remapper.map(InvocationHiderTransformer.VAULT_CLASS) + ".class";
            verifier.verify(mappedVault, vault);
            output.put(mappedVault, vault);
        }
        Watermark.addJarWatermark(output, config, mappings, watermarkPayload);
        JarIO.write(outputJar, output);
        JarIO.read(outputJar);
        return new ObfuscationReport(outputJar, classes.size(), mappings.classes().size(), strings.encryptedStrings());
    }

    private static Map<String, ClassNode> readClasses(JarContent jar) {
        Map<String, ClassNode> classes = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> entry : jar.entries().entrySet()) {
            if (!entry.getKey().endsWith(".class")) {
                continue;
            }
            try {
                ClassReader reader = new ClassReader(entry.getValue());
                ClassNode node = new ClassNode();
                reader.accept(node, 0);
                classes.put(node.name, node);
            } catch (RuntimeException e) {
                throw new DexfuscatorException("failed to parse class " + entry.getKey(), e);
            }
        }
        return classes;
    }

    private static Map<String, SafeClassWriter.ClassInfo> readHierarchy(JarContent jar, Map<String, ClassNode> classes) {
        Map<String, SafeClassWriter.ClassInfo> hierarchy = new HashMap<>();
        for (ClassNode node : classes.values()) {
            addHierarchy(hierarchy, node);
        }
        for (Map.Entry<String, byte[]> entry : jar.entries().entrySet()) {
            if (!entry.getKey().endsWith(".jar")) {
                continue;
            }
            try (JarInputStream nested = new JarInputStream(new ByteArrayInputStream(entry.getValue()))) {
                java.util.jar.JarEntry nestedEntry;
                while ((nestedEntry = nested.getNextJarEntry()) != null) {
                    if (nestedEntry.isDirectory() || !nestedEntry.getName().endsWith(".class")) {
                        continue;
                    }
                    ClassReader reader = new ClassReader(nested.readAllBytes());
                    ClassNode node = new ClassNode();
                    reader.accept(node, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                    addHierarchy(hierarchy, node);
                }
            } catch (IOException | RuntimeException e) {
                throw new DexfuscatorException("failed to read nested jar hierarchy: " + entry.getKey(), e);
            }
        }
        return Map.copyOf(hierarchy);
    }

    private static void addHierarchy(Map<String, SafeClassWriter.ClassInfo> hierarchy, ClassNode node) {
        hierarchy.put(node.name, new SafeClassWriter.ClassInfo(
                node.superName,
                node.interfaces == null ? List.of() : List.copyOf(node.interfaces),
                (node.access & Opcodes.ACC_INTERFACE) != 0));
    }

    private static byte[] readBundledClass(String resourceName) {
        try (InputStream input = ObfuscationPipeline.class.getClassLoader().getResourceAsStream(resourceName)) {
            if (input == null) {
                throw new DexfuscatorException("missing bundled runtime class: " + resourceName);
            }
            return input.readAllBytes();
        } catch (IOException e) {
            throw new DexfuscatorException("failed to read bundled runtime class: " + resourceName, e);
        }
    }

    private static byte[] remapBundledClass(byte[] classBytes, DexRemapper remapper) {
        ClassReader reader = new ClassReader(classBytes);
        SafeClassWriter writer = new SafeClassWriter(SafeClassWriter.COMPUTE_FRAMES | SafeClassWriter.COMPUTE_MAXS);
        reader.accept(new ClassRemapper(writer, remapper), 0);
        return writer.toByteArray();
    }

    private static byte[] remapResource(String name, byte[] bytes, MappingPlan mappings) {
        if (!name.equals("fabric.mod.json") && !name.equals("META-INF/MANIFEST.MF")) {
            return bytes;
        }
        String text = new String(bytes, StandardCharsets.UTF_8);
        for (Map.Entry<String, String> mapping : mappings.classes().entrySet()) {
            text = text.replace(mapping.getKey().replace('/', '.'), mapping.getValue().replace('/', '.'));
            text = text.replace(mapping.getKey(), mapping.getValue());
        }
        return text.getBytes(StandardCharsets.UTF_8);
    }
}

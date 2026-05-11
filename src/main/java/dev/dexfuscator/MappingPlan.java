package dev.dexfuscator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

final class MappingPlan {
    private final Map<String, String> classes = new LinkedHashMap<>();
    private final Map<MemberKey, String> fields = new HashMap<>();
    private final Map<MemberKey, String> methods = new HashMap<>();

    static MappingPlan create(
            Map<String, ClassNode> classNodes,
            FabricMetadata metadata,
            DexfuscatorConfig config) {
        MappingPlan plan = new MappingPlan();
        if (!config.rename().enabled()) {
            return plan;
        }

        KeepRules keepRules = new KeepRules(config.rename().keep());
        Set<String> entrypoints = metadata.entrypointClasses();
        Set<String> mixins = metadata.mixinClasses();
        int classIndex = 0;
        int memberIndex = 0;
        String seed = normalizedSeed(config.seed());

        for (ClassNode node : classNodes.values()) {
            boolean excluded = mixins.contains(node.name) || keepRules.matches(node.name)
                    || (entrypoints.contains(node.name) && config.profile() == Profile.SAFE);
            if (!excluded && shouldRenameClass(node, config.profile())) {
                plan.classes.put(node.name, targetClassName(node.name, seed, classIndex++));
            }
        }

        for (ClassNode node : classNodes.values()) {
            boolean mixin = mixins.contains(node.name);
            boolean keep = keepRules.matches(node.name);
            if (mixin || keep) {
                continue;
            }
            for (FieldNode field : node.fields) {
                if (shouldRenameField(field)) {
                    plan.fields.put(new MemberKey(node.name, field.name, field.desc), "f" + memberIndex++);
                }
            }
            for (MethodNode method : node.methods) {
                if (shouldRenameMethod(method)) {
                    plan.methods.put(new MemberKey(node.name, method.name, method.desc), "m" + memberIndex++);
                }
            }
        }
        return plan;
    }

    void addClassMapping(String from, String to) {
        classes.put(from, to);
    }

    Map<String, String> classes() {
        return classes;
    }

    String mapField(String owner, String name, String descriptor) {
        return fields.get(new MemberKey(owner, name, descriptor));
    }

    String mapMethod(String owner, String name, String descriptor) {
        return methods.get(new MemberKey(owner, name, descriptor));
    }

    String mappingText() {
        StringBuilder text = new StringBuilder();
        classes.forEach((from, to) -> text.append("CLASS ").append(from).append(" -> ").append(to).append('\n'));
        fields.forEach((from, to) -> text.append("FIELD ").append(from.owner()).append('.').append(from.name())
                .append(' ').append(from.descriptor()).append(" -> ").append(to).append('\n'));
        methods.forEach((from, to) -> text.append("METHOD ").append(from.owner()).append('.').append(from.name())
                .append(from.descriptor()).append(" -> ").append(to).append('\n'));
        return text.toString();
    }

    private static boolean shouldRenameClass(ClassNode node, Profile profile) {
        if ((node.access & (Opcodes.ACC_ANNOTATION | Opcodes.ACC_ENUM | Opcodes.ACC_MODULE | Opcodes.ACC_RECORD)) != 0) {
            return false;
        }
        boolean nonPublic = (node.access & Opcodes.ACC_PUBLIC) == 0;
        boolean internalPackage = node.name.contains("/internal/") || node.name.contains("/impl/");
        return switch (profile) {
            case SAFE -> nonPublic || internalPackage;
            case BALANCED, AGGRESSIVE -> true;
        };
    }

    private static boolean shouldRenameField(FieldNode field) {
        if ("serialVersionUID".equals(field.name)) {
            return false;
        }
        if ((field.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED | Opcodes.ACC_SYNTHETIC | Opcodes.ACC_ENUM)) != 0) {
            return false;
        }
        return true;
    }

    private static boolean shouldRenameMethod(MethodNode method) {
        if (method.name.equals("<init>") || method.name.equals("<clinit>") || method.name.startsWith("lambda$")) {
            return false;
        }
        if (method.name.startsWith("dx$")) {
            return false;
        }
        if ((method.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED | Opcodes.ACC_SYNTHETIC | Opcodes.ACC_BRIDGE)) != 0) {
            return false;
        }
        return true;
    }

    private static String targetClassName(String originalName, String seed, int index) {
        String packageName = "";
        int slash = originalName.lastIndexOf('/');
        if (slash >= 0) {
            packageName = originalName.substring(0, slash + 1);
        }
        return packageName + "D" + digest(seed + ":" + originalName + ":" + index).substring(0, 10);
    }

    private static String normalizedSeed(String seed) {
        return seed == null || seed.isBlank() || seed.equalsIgnoreCase("auto") ? "dexfuscator-v1" : seed;
    }

    private static String digest(String value) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder();
            for (byte b : hash) {
                out.append(String.format("%02x", b));
            }
            return out.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    record MemberKey(String owner, String name, String descriptor) {
    }
}

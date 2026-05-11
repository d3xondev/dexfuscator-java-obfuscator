package dev.dexfuscator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

final class NoiseTransformer {
    private static final String FIELD_NAME = "dx$n";

    void transform(ClassNode node, boolean excluded, Profile profile) {
        if (excluded || node.name.equals(StringEncryptionTransformer.VAULT_CLASS) || (node.access & Opcodes.ACC_INTERFACE) != 0) {
            return;
        }
        ensureNoiseField(node);
        int methodCount = switch (profile) {
            case SAFE -> 6;
            case BALANCED -> 14;
            case AGGRESSIVE -> 28;
        };
        for (int i = 0; i < methodCount; i++) {
            String name = "n" + digest(node.name + ":" + i).substring(0, 12);
            if (node.methods.stream().noneMatch(method -> method.name.equals(name))) {
                node.methods.add(noiseMethod(name, i));
            }
        }
        for (MethodNode method : node.methods) {
            if (eligible(method)) {
                method.instructions.insert(noisePrefix(node.name));
                method.instructions.insert(reachableNoiseCall(node.name, method.name.hashCode()));
            }
        }
    }

    private static void ensureNoiseField(ClassNode node) {
        if (node.fields.stream().noneMatch(field -> field.name.equals(FIELD_NAME))) {
            node.fields.add(new FieldNode(
                    Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                    FIELD_NAME,
                    "I",
                    null,
                    0));
        }
    }

    private static boolean eligible(MethodNode method) {
        if (method.name.equals("<init>") || method.name.equals("<clinit>") || method.name.startsWith("n")) {
            return false;
        }
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
            return false;
        }
        return method.instructions != null && method.instructions.size() > 4;
    }

    private static InsnList noisePrefix(String owner) {
        LabelNode skip = new LabelNode();
        InsnList instructions = new InsnList();
        instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, owner, FIELD_NAME, "I"));
        instructions.add(pushInt(0x13572468));
        instructions.add(new InsnNode(Opcodes.IXOR));
        instructions.add(new JumpInsnNode(Opcodes.IFNE, skip));
        instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, owner, FIELD_NAME, "I"));
        instructions.add(pushInt(7));
        instructions.add(new InsnNode(Opcodes.IADD));
        instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, owner, FIELD_NAME, "I"));
        instructions.add(skip);
        return instructions;
    }

    private static InsnList reachableNoiseCall(String owner, int seed) {
        LabelNode skip = new LabelNode();
        InsnList instructions = new InsnList();
        instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, owner, FIELD_NAME, "I"));
        instructions.add(pushInt(seed));
        instructions.add(new InsnNode(Opcodes.IXOR));
        instructions.add(new JumpInsnNode(Opcodes.IFEQ, skip));
        instructions.add(pushInt(seed ^ 0x51ed270b));
        instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, owner, firstNoiseName(owner), "(I)I", false));
        instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, owner, FIELD_NAME, "I"));
        instructions.add(skip);
        return instructions;
    }

    private static MethodNode noiseMethod(String name, int index) {
        MethodNode method = new MethodNode(
                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                name,
                "(I)I",
                null,
                null);
        LabelNode loop = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode branch = new LabelNode();
        method.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        method.instructions.add(pushInt(0x45d9f3b + index));
        method.instructions.add(new InsnNode(Opcodes.IXOR));
        method.instructions.add(new VarInsnNode(Opcodes.ISTORE, 1));
        method.instructions.add(new InsnNode(Opcodes.ICONST_0));
        method.instructions.add(new VarInsnNode(Opcodes.ISTORE, 2));
        method.instructions.add(loop);
        method.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        method.instructions.add(pushInt(18 + (index % 11)));
        method.instructions.add(new JumpInsnNode(Opcodes.IF_ICMPGE, end));
        method.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        method.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        method.instructions.add(pushInt(index + 3));
        method.instructions.add(new InsnNode(Opcodes.IMUL));
        method.instructions.add(new InsnNode(Opcodes.IXOR));
        method.instructions.add(new VarInsnNode(Opcodes.ISTORE, 1));
        method.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        method.instructions.add(new InsnNode(Opcodes.ICONST_1));
        method.instructions.add(new InsnNode(Opcodes.IAND));
        method.instructions.add(new JumpInsnNode(Opcodes.IFEQ, branch));
        method.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        method.instructions.add(pushInt(index * 31 + 17));
        method.instructions.add(new InsnNode(Opcodes.IADD));
        method.instructions.add(new VarInsnNode(Opcodes.ISTORE, 1));
        method.instructions.add(branch);
        method.instructions.add(new IincInsnNode(2, 1));
        method.instructions.add(new JumpInsnNode(Opcodes.GOTO, loop));
        method.instructions.add(end);
        method.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        method.instructions.add(new InsnNode(Opcodes.IRETURN));
        return method;
    }

    private static String firstNoiseName(String owner) {
        return "n" + digest(owner + ":0").substring(0, 12);
    }

    private static org.objectweb.asm.tree.AbstractInsnNode pushInt(int value) {
        if (value >= -1 && value <= 5) {
            return new InsnNode(Opcodes.ICONST_0 + value);
        }
        if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            return new IntInsnNode(Opcodes.BIPUSH, value);
        }
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            return new IntInsnNode(Opcodes.SIPUSH, value);
        }
        return new LdcInsnNode(value);
    }

    private static String digest(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}

package dev.dexfuscator;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MethodInsnNode;

final class ControlFlowTransformer {
    private static final String GUARD_FIELD = "dx$guard";

    void transform(ClassNode node, boolean excluded, Profile profile) {
        if (excluded || profile == Profile.SAFE || (node.access & Opcodes.ACC_INTERFACE) != 0) {
            return;
        }
        if (node.fields.stream().noneMatch(field -> field.name.equals(GUARD_FIELD))) {
            node.fields.add(new FieldNode(
                    Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                    GUARD_FIELD,
                    "I",
                    null,
                    null));
        }
        for (MethodNode method : node.methods) {
            if (!eligible(method)) {
                continue;
            }
            LabelNode continueLabel = new LabelNode();
            InsnList guard = new InsnList();
            guard.add(new FieldInsnNode(Opcodes.GETSTATIC, node.name, GUARD_FIELD, "I"));
            guard.add(new LdcInsnNode(0x5a5a5a5a));
            guard.add(new InsnNode(Opcodes.IXOR));
            guard.add(new JumpInsnNode(Opcodes.IFNE, continueLabel));
            guard.add(new MethodInsnNode(Opcodes.INVOKESTATIC, node.name, "dx$trap", "()V", false));
            guard.add(continueLabel);
            method.instructions.insert(guard);
        }
        if (node.methods.stream().noneMatch(method -> method.name.equals("dx$trap") && method.desc.equals("()V"))) {
            node.methods.add(trapMethod());
        }
    }

    private static boolean eligible(MethodNode method) {
        if (method.name.equals("<init>") || method.name.equals("<clinit>") || method.name.startsWith("dx$")) {
            return false;
        }
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
            return false;
        }
        return method.instructions != null && method.instructions.size() > 12;
    }

    private static MethodNode trapMethod() {
        MethodNode method = new MethodNode(
                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                "dx$trap",
                "()V",
                null,
                null);
        method.instructions.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.NEW, "java/lang/IllegalStateException"));
        method.instructions.add(new InsnNode(Opcodes.DUP));
        method.instructions.add(new MethodInsnNode(
                Opcodes.INVOKESPECIAL,
                "java/lang/IllegalStateException",
                "<init>",
                "()V",
                false));
        method.instructions.add(new InsnNode(Opcodes.ATHROW));
        return method;
    }
}

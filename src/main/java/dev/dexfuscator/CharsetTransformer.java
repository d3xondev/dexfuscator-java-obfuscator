package dev.dexfuscator;

import java.util.ListIterator;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

final class CharsetTransformer {
    void transform(ClassNode node, boolean excluded, StringEncryptionTransformer strings) {
        if (excluded) {
            return;
        }
        for (MethodNode method : node.methods) {
            if (method.instructions == null || method.name.equals("dex$watermark")) {
                continue;
            }
            ListIterator<AbstractInsnNode> iterator = method.instructions.iterator();
            while (iterator.hasNext()) {
                AbstractInsnNode instruction = iterator.next();
                if (instruction instanceof FieldInsnNode field
                        && field.getOpcode() == Opcodes.GETSTATIC
                        && field.owner.equals("java/nio/charset/StandardCharsets")
                        && field.name.equals("UTF_8")) {
                    InsnList replacement = new InsnList();
                    strings.emitDecryptCall(replacement, "UTF-8");
                    replacement.add(new MethodInsnNode(
                            Opcodes.INVOKESTATIC,
                            "java/nio/charset/Charset",
                            "forName",
                            "(Ljava/lang/String;)Ljava/nio/charset/Charset;",
                            false));
                    method.instructions.insert(instruction, replacement);
                    iterator.remove();
                }
            }
        }
    }
}

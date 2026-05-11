package dev.dexfuscator;

import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.MethodNode;

final class DebugInfoTransformer {
    void transform(ClassNode node, boolean keepLineNumbers) {
        node.sourceFile = null;
        node.sourceDebug = null;
        for (MethodNode method : node.methods) {
            method.localVariables = null;
            if (!keepLineNumbers && method.instructions != null) {
                for (AbstractInsnNode instruction : method.instructions.toArray()) {
                    if (instruction instanceof LineNumberNode) {
                        method.instructions.remove(instruction);
                    }
                }
            }
        }
    }
}

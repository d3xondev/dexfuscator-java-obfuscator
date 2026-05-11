package dev.dexfuscator;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.util.CheckClassAdapter;

final class BytecodeVerifier {
    void verify(String name, byte[] bytes) {
        try {
            ClassReader reader = new ClassReader(bytes);
            ClassNode node = new ClassNode();
            reader.accept(node, ClassReader.SKIP_FRAMES);
            reader.accept(new CheckClassAdapter(new ClassVisitor(Opcodes.ASM9) {
            }, false), ClassReader.SKIP_FRAMES);
        } catch (RuntimeException e) {
            if (e instanceof DexfuscatorException dexfuscatorException) {
                throw dexfuscatorException;
            }
            throw new DexfuscatorException("bytecode verification failed for " + name + ": " + e.getMessage(), e);
        }
    }
}

package dev.dexfuscator;

import java.util.Arrays;
import java.util.ListIterator;
import java.util.function.BiConsumer;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

final class ConcatRecipeTransformer {
    void transform(MethodNode method, BiConsumer<InsnList, String> stringEmitter) {
        if (method.instructions == null) {
            return;
        }
        ListIterator<AbstractInsnNode> iterator = method.instructions.iterator();
        while (iterator.hasNext()) {
            AbstractInsnNode instruction = iterator.next();
            if (!(instruction instanceof InvokeDynamicInsnNode indy) || !isStringConcat(indy)) {
                continue;
            }
            if (indy.bsmArgs.length == 0 || !(indy.bsmArgs[0] instanceof String recipe)) {
                continue;
            }
            InsnList replacement = new InsnList();
            Type[] args = Type.getArgumentTypes(indy.desc);
            int[] locals = new int[args.length];
            int nextLocal = method.maxLocals;
            for (int i = args.length - 1; i >= 0; i--) {
                int local = nextLocal;
                nextLocal += args[i].getSize();
                locals[i] = local;
                replacement.add(new VarInsnNode(args[i].getOpcode(Opcodes.ISTORE), local));
            }
            replacement.add(new TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
            replacement.add(new org.objectweb.asm.tree.InsnNode(Opcodes.DUP));
            replacement.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false));
            Object[] constants = indy.bsmArgs.length > 1 ? Arrays.copyOfRange(indy.bsmArgs, 1, indy.bsmArgs.length) : new Object[0];
            int constantIndex = 0;
            int argIndex = 0;
            StringBuilder literal = new StringBuilder();
            for (int i = 0; i < recipe.length(); i++) {
                char part = recipe.charAt(i);
                if (part == '\u0001') {
                    flushLiteral(replacement, literal, stringEmitter);
                    Type arg = args[argIndex];
                    replacement.add(new VarInsnNode(arg.getOpcode(Opcodes.ILOAD), locals[argIndex++]));
                    replacement.add(new MethodInsnNode(
                            Opcodes.INVOKEVIRTUAL,
                            "java/lang/StringBuilder",
                            "append",
                            appendDescriptor(arg),
                            false));
                } else if (part == '\u0002' && constantIndex < constants.length) {
                    flushLiteral(replacement, literal, stringEmitter);
                    stringEmitter.accept(replacement, constants[constantIndex++].toString());
                    replacement.add(new MethodInsnNode(
                            Opcodes.INVOKEVIRTUAL,
                            "java/lang/StringBuilder",
                            "append",
                            "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                            false));
                } else {
                    literal.append(part);
                }
            }
            flushLiteral(replacement, literal, stringEmitter);
            replacement.add(new MethodInsnNode(
                    Opcodes.INVOKEVIRTUAL,
                    "java/lang/StringBuilder",
                    "toString",
                    "()Ljava/lang/String;",
                    false));
            method.instructions.insert(instruction, replacement);
            iterator.remove();
            method.maxLocals = Math.max(method.maxLocals, nextLocal);
        }
    }

    private static void flushLiteral(InsnList replacement, StringBuilder literal, BiConsumer<InsnList, String> stringEmitter) {
        if (literal.isEmpty()) {
            return;
        }
        stringEmitter.accept(replacement, literal.toString());
        replacement.add(new MethodInsnNode(
                Opcodes.INVOKEVIRTUAL,
                "java/lang/StringBuilder",
                "append",
                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                false));
        literal.setLength(0);
    }

    private static String appendDescriptor(Type type) {
        return switch (type.getSort()) {
            case Type.BOOLEAN -> "(Z)Ljava/lang/StringBuilder;";
            case Type.CHAR -> "(C)Ljava/lang/StringBuilder;";
            case Type.BYTE, Type.SHORT, Type.INT -> "(I)Ljava/lang/StringBuilder;";
            case Type.FLOAT -> "(F)Ljava/lang/StringBuilder;";
            case Type.LONG -> "(J)Ljava/lang/StringBuilder;";
            case Type.DOUBLE -> "(D)Ljava/lang/StringBuilder;";
            default -> "(Ljava/lang/Object;)Ljava/lang/StringBuilder;";
        };
    }

    private static boolean isStringConcat(InvokeDynamicInsnNode node) {
        if (!(node.bsm instanceof Handle handle)) {
            return false;
        }
        return handle.getOwner().equals("java/lang/invoke/StringConcatFactory")
                && handle.getName().equals("makeConcatWithConstants");
    }
}

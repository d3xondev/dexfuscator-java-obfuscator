package dev.dexfuscator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.ListIterator;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

final class InvocationHiderTransformer {
    static final String VAULT_CLASS = "dev/dexfuscator/runtime/InvokeVault";
    private final SecureRandom random = new SecureRandom(new byte[] { 0x44, 0x58, 0x49, 0x21 });
    private int hiddenInvocations;

    int hiddenInvocations() {
        return hiddenInvocations;
    }

    void transform(ClassNode node, boolean excluded, Profile profile) {
        if (excluded || profile == Profile.SAFE || node.name.startsWith("dev/dexfuscator/runtime/")) {
            return;
        }
        for (MethodNode method : node.methods) {
            if (method.instructions == null || method.name.equals("dex$watermark")) {
                continue;
            }
            int nextLocal = method.maxLocals;
            ListIterator<AbstractInsnNode> iterator = method.instructions.iterator();
            while (iterator.hasNext()) {
                AbstractInsnNode instruction = iterator.next();
                if (!(instruction instanceof MethodInsnNode call) || !shouldHide(call)) {
                    continue;
                }
                Replacement replacement = replacement(call, nextLocal);
                nextLocal = replacement.nextLocal();
                method.instructions.insert(instruction, replacement.instructions());
                iterator.remove();
                hiddenInvocations++;
            }
            method.maxLocals = Math.max(method.maxLocals, nextLocal);
        }
    }

    private static boolean shouldHide(MethodInsnNode call) {
        if (call.name.equals("<init>") || call.name.equals("<clinit>")) {
            return false;
        }
        return call.owner.startsWith("java/net/http/")
                || call.owner.equals("java/net/URI")
                || call.owner.equals("java/time/Duration")
                || call.owner.startsWith("net/minecraft/")
                || call.owner.startsWith("com/mojang/authlib/")
                || call.owner.startsWith("com/google/gson/");
    }

    private Replacement replacement(MethodInsnNode call, int nextLocal) {
        Type[] args = Type.getArgumentTypes(call.desc);
        Type returnType = Type.getReturnType(call.desc);
        boolean isStatic = call.getOpcode() == Opcodes.INVOKESTATIC;
        int[] argLocals = new int[args.length];
        InsnList instructions = new InsnList();

        for (int i = args.length - 1; i >= 0; i--) {
            int local = nextLocal;
            nextLocal += args[i].getSize();
            argLocals[i] = local;
            instructions.add(new VarInsnNode(args[i].getOpcode(Opcodes.ISTORE), local));
        }

        if (!isStatic) {
            int targetLocal = nextLocal++;
            instructions.add(new VarInsnNode(Opcodes.ASTORE, targetLocal));
            instructions.add(new VarInsnNode(Opcodes.ALOAD, targetLocal));
        }

        pushEncrypted(instructions, encrypt(call.owner));
        pushEncrypted(instructions, encrypt(call.name));
        pushEncrypted(instructions, encrypt(call.desc));
        buildArgs(instructions, args, argLocals);
        instructions.add(new MethodInsnNode(
                Opcodes.INVOKESTATIC,
                VAULT_CLASS,
                isStatic
                        ? "s"
                        : "v",
                isStatic
                        ? "(Ljava/lang/String;ILjava/lang/String;ILjava/lang/String;I[Ljava/lang/Object;)Ljava/lang/Object;"
                        : "(Ljava/lang/Object;Ljava/lang/String;ILjava/lang/String;ILjava/lang/String;I[Ljava/lang/Object;)Ljava/lang/Object;",
                false));
        adaptReturn(instructions, returnType);
        return new Replacement(instructions, nextLocal);
    }

    private static void buildArgs(InsnList instructions, Type[] args, int[] locals) {
        pushInt(instructions, args.length);
        instructions.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
        for (int i = 0; i < args.length; i++) {
            instructions.add(new InsnNode(Opcodes.DUP));
            pushInt(instructions, i);
            instructions.add(new VarInsnNode(args[i].getOpcode(Opcodes.ILOAD), locals[i]));
            box(instructions, args[i]);
            instructions.add(new InsnNode(Opcodes.AASTORE));
        }
    }

    private static void adaptReturn(InsnList instructions, Type returnType) {
        switch (returnType.getSort()) {
            case Type.VOID -> instructions.add(new InsnNode(Opcodes.POP));
            case Type.BOOLEAN -> unbox(instructions, "java/lang/Boolean", "booleanValue", "()Z");
            case Type.BYTE -> unbox(instructions, "java/lang/Byte", "byteValue", "()B");
            case Type.CHAR -> unbox(instructions, "java/lang/Character", "charValue", "()C");
            case Type.SHORT -> unbox(instructions, "java/lang/Short", "shortValue", "()S");
            case Type.INT -> unbox(instructions, "java/lang/Integer", "intValue", "()I");
            case Type.FLOAT -> unbox(instructions, "java/lang/Float", "floatValue", "()F");
            case Type.LONG -> unbox(instructions, "java/lang/Long", "longValue", "()J");
            case Type.DOUBLE -> unbox(instructions, "java/lang/Double", "doubleValue", "()D");
            case Type.ARRAY -> instructions.add(new TypeInsnNode(Opcodes.CHECKCAST, returnType.getInternalName()));
            case Type.OBJECT -> instructions.add(new TypeInsnNode(Opcodes.CHECKCAST, returnType.getInternalName()));
            default -> {
            }
        }
    }

    private static void box(InsnList instructions, Type type) {
        switch (type.getSort()) {
            case Type.BOOLEAN -> instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Boolean", "valueOf", "(Z)Ljava/lang/Boolean;", false));
            case Type.BYTE -> instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Byte", "valueOf", "(B)Ljava/lang/Byte;", false));
            case Type.CHAR -> instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Character", "valueOf", "(C)Ljava/lang/Character;", false));
            case Type.SHORT -> instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Short", "valueOf", "(S)Ljava/lang/Short;", false));
            case Type.INT -> instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false));
            case Type.FLOAT -> instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false));
            case Type.LONG -> instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false));
            case Type.DOUBLE -> instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false));
            default -> {
            }
        }
    }

    private static void unbox(InsnList instructions, String owner, String name, String descriptor) {
        instructions.add(new TypeInsnNode(Opcodes.CHECKCAST, owner));
        instructions.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, owner, name, descriptor, false));
    }

    private static void pushEncrypted(InsnList instructions, EncryptedString encrypted) {
        instructions.add(new LdcInsnNode(encrypted.payload()));
        pushInt(instructions, encrypted.salt());
    }

    private static void pushInt(InsnList instructions, int value) {
        if (value >= -1 && value <= 5) {
            instructions.add(new InsnNode(Opcodes.ICONST_0 + value));
        } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            instructions.add(new IntInsnNode(Opcodes.BIPUSH, value));
        } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            instructions.add(new IntInsnNode(Opcodes.SIPUSH, value));
        } else {
            instructions.add(new LdcInsnNode(value));
        }
    }

    private EncryptedString encrypt(String value) {
        try {
            int salt = random.nextInt();
            byte[] iv = new byte[16];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key(salt), "AES"), new IvParameterSpec(iv));
            byte[] body = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
            byte[] packed = new byte[iv.length + body.length];
            System.arraycopy(iv, 0, packed, 0, iv.length);
            System.arraycopy(body, 0, packed, iv.length, body.length);
            return new EncryptedString(Base64.getEncoder().encodeToString(packed), salt);
        } catch (Exception e) {
            throw new DexfuscatorException("failed to encrypt invocation metadata", e);
        }
    }

    private static byte[] key(int salt) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update((salt ^ 0x4d5a13c7) >>> 24 == 0 ? (byte) 0x5d : (byte) (salt >>> 24));
        digest.update((byte) salt);
        digest.update((byte) (salt >>> 8));
        digest.update((byte) (salt >>> 16));
        digest.update("dexfuscator-string-vault".getBytes(StandardCharsets.UTF_8));
        return Arrays.copyOf(digest.digest(), 16);
    }

    private record EncryptedString(String payload, int salt) {
    }

    private record Replacement(InsnList instructions, int nextLocal) {
    }
}

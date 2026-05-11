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
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

final class StringEncryptionTransformer {
    static final String VAULT_CLASS = "dev/dexfuscator/runtime/StringVault";
    private final SecureRandom random = new SecureRandom(new byte[] { 0x44, 0x58, 0x31, 0x21 });
    private int encryptedStrings;

    int encryptedStrings() {
        return encryptedStrings;
    }

    void transform(ClassNode node, boolean excluded) {
        if (excluded || node.name.equals(VAULT_CLASS)) {
            return;
        }
        boolean changed = transformFieldConstants(node);
        for (MethodNode method : node.methods) {
            if (method.instructions == null) {
                continue;
            }
            ListIterator<AbstractInsnNode> iterator = method.instructions.iterator();
            while (iterator.hasNext()) {
                AbstractInsnNode instruction = iterator.next();
                if (instruction instanceof LdcInsnNode ldc && ldc.cst instanceof String value && shouldEncrypt(value)) {
                    EncryptedString encrypted = encrypt(value);
                    method.instructions.insert(instruction, decryptCall(encrypted));
                    iterator.remove();
                    encryptedStrings++;
                    changed = true;
                }
            }
        }
        if (changed) {
            ensureClassInitializer(node);
        }
    }

    void emitDecryptCall(InsnList instructions, String value) {
        EncryptedString encrypted = encrypt(value);
        instructions.add(decryptCall(encrypted));
        encryptedStrings++;
    }

    private boolean transformFieldConstants(ClassNode node) {
        boolean changed = false;
        for (FieldNode field : node.fields) {
            if (!"Ljava/lang/String;".equals(field.desc) || !(field.value instanceof String value) || !shouldEncrypt(value)) {
                continue;
            }
            field.value = null;
            EncryptedString encrypted = encrypt(value);
            MethodNode classInitializer = ensureClassInitializer(node);
            InsnList assign = decryptCall(encrypted);
            assign.add(new FieldInsnNode(Opcodes.PUTSTATIC, node.name, field.name, field.desc));
            classInitializer.instructions.insert(assign);
            encryptedStrings++;
            changed = true;
        }
        return changed;
    }

    private MethodNode ensureClassInitializer(ClassNode node) {
        for (MethodNode method : node.methods) {
            if (method.name.equals("<clinit>") && method.desc.equals("()V")) {
                return method;
            }
        }
        MethodNode method = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        method.instructions.add(new InsnNode(Opcodes.RETURN));
        node.methods.add(method);
        return method;
    }

    private static boolean shouldEncrypt(String value) {
        return value.length() >= 2 && !value.startsWith("\u0000");
    }

    private InsnList decryptCall(EncryptedString encrypted) {
        InsnList replacement = new InsnList();
        replacement.add(new LdcInsnNode(encrypted.payload()));
        replacement.add(pushInt(encrypted.salt()));
        replacement.add(new MethodInsnNode(
                Opcodes.INVOKESTATIC,
                VAULT_CLASS,
                "a",
                "(Ljava/lang/String;I)Ljava/lang/String;",
                false));
        return replacement;
    }

    private EncryptedString encrypt(String value) {
        try {
            int salt = random.nextInt();
            byte[] iv = new byte[16];
            random.nextBytes(iv);
            byte[] key = key(salt);
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            byte[] body = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
            byte[] packed = new byte[iv.length + body.length];
            System.arraycopy(iv, 0, packed, 0, iv.length);
            System.arraycopy(body, 0, packed, iv.length, body.length);
            return new EncryptedString(Base64.getEncoder().encodeToString(packed), salt);
        } catch (Exception e) {
            throw new DexfuscatorException("failed to encrypt string constant", e);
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

    private static AbstractInsnNode pushInt(int value) {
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

    private record EncryptedString(String payload, int salt) {
    }
}

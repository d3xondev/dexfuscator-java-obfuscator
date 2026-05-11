package dev.dexfuscator.runtime;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class StringVault {
    private StringVault() {
    }

    public static String a(String payload, int salt) {
        try {
            byte[] packed = Base64.getDecoder().decode(payload);
            byte[] iv = Arrays.copyOfRange(packed, 0, 16);
            byte[] body = Arrays.copyOfRange(packed, 16, packed.length);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update((salt ^ 0x4d5a13c7) >>> 24 == 0 ? (byte) 0x5d : (byte) (salt >>> 24));
            digest.update((byte) salt);
            digest.update((byte) (salt >>> 8));
            digest.update((byte) (salt >>> 16));
            digest.update("dexfuscator-string-vault".getBytes(StandardCharsets.UTF_8));
            byte[] key = Arrays.copyOf(digest.digest(), 16);
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return new String(cipher.doFinal(body), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}

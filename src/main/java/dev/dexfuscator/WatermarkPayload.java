package dev.dexfuscator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

record WatermarkPayload(String owner, String text, String hash) {
    static WatermarkPayload create(String owner, String text) {
        return new WatermarkPayload(owner, text, sha256(owner + "\n" + text));
    }

    byte[] markerBytes() {
        return hash.getBytes(StandardCharsets.UTF_8);
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}

package dev.dexfuscator;

public final class DexfuscatorException extends RuntimeException {
    public DexfuscatorException(String message) {
        super(message);
    }

    public DexfuscatorException(String message, Throwable cause) {
        super(message, cause);
    }
}

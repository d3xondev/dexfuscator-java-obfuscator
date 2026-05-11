package dev.dexfuscator;

public enum Profile {
    SAFE,
    BALANCED,
    AGGRESSIVE;

    public static Profile parse(String value) {
        for (Profile profile : values()) {
            if (profile.name().equalsIgnoreCase(value)) {
                return profile;
            }
        }
        throw new DexfuscatorException("invalid profile '" + value + "'; expected safe, balanced, or aggressive");
    }
}

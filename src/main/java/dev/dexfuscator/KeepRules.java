package dev.dexfuscator;

import java.util.List;

final class KeepRules {
    private final List<String> patterns;

    KeepRules(List<String> patterns) {
        this.patterns = patterns;
    }

    boolean matches(String internalName) {
        String dotted = internalName.replace('/', '.');
        for (String pattern : patterns) {
            if (matches(pattern, dotted)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matches(String pattern, String value) {
        String regex = pattern
                .replace(".", "\\.")
                .replace("**", "\u0000")
                .replace("*", "[^.]*")
                .replace("\u0000", ".*");
        return value.matches(regex);
    }
}

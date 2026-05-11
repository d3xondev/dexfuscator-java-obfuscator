package dev.dexfuscator;

import java.nio.file.Path;

public record ObfuscationReport(Path outputJar, int classCount, int renamedClassCount, int encryptedStringCount) {
}

package dev.dexfuscator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class DexfuscatorConfigTest {
    @TempDir
    Path tempDir;

    @Test
    void loadsYamlConfig() throws Exception {
        Path configFile = tempDir.resolve("dexfuscator.yml");
        Files.writeString(configFile, """
                profile: balanced
                seed: fixed
                watermark:
                  enabled: false
                  owner: Dex
                  file: mark.txt
                rename:
                  enabled: true
                  keep:
                    - "com.example.api.**"
                strings:
                  enabled: false
                controlFlow:
                  enabled: true
                debug:
                  keepLineNumbers: false
                output:
                  mappingFile: true
                """);

        DexfuscatorConfig config = DexfuscatorConfig.load(configFile);

        assertEquals(Profile.BALANCED, config.profile());
        assertEquals("fixed", config.seed());
        assertFalse(config.watermark().enabled());
        assertEquals("Dex", config.watermark().owner());
        assertEquals("mark.txt", config.watermark().file());
        assertEquals("com.example.api.**", config.rename().keep().getFirst());
        assertFalse(config.strings().enabled());
        assertTrue(config.controlFlow().enabled());
        assertFalse(config.debug().keepLineNumbers());
        assertTrue(config.output().mappingFile());
    }
}

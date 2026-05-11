package dev.dexfuscator;

import java.nio.file.Path;

public final class Main {
    private Main() {
    }

    public static void main(String[] args) {
        try {
            CliOptions options = CliOptions.parse(args);
            DexfuscatorConfig config = options.configPath() == null
                    ? DexfuscatorConfig.defaults()
                    : DexfuscatorConfig.load(options.configPath());
            if (options.profile() != null) {
                config = config.withProfile(options.profile());
            }

            ObfuscationReport report = new ObfuscationPipeline().run(options.inputJar(), options.outputJar(), config);
            System.out.printf(
                    "Dexfuscator wrote %s (%d classes, %d renamed classes, %d encrypted strings)%n",
                    report.outputJar(),
                    report.classCount(),
                    report.renamedClassCount(),
                    report.encryptedStringCount());
        } catch (DexfuscatorException e) {
            System.err.println("dexfuscator: " + e.getMessage());
            System.exit(1);
        } catch (Exception e) {
            System.err.println("dexfuscator: unexpected failure: " + e.getMessage());
            e.printStackTrace(System.err);
            System.exit(1);
        }
    }

    record CliOptions(Path inputJar, Path outputJar, Path configPath, Profile profile) {
        static CliOptions parse(String[] args) {
            if (args.length == 0 || "--help".equals(args[0]) || "-h".equals(args[0])) {
                throw new DexfuscatorException("""
                        usage: dexfuscator <input.jar> -o <output.jar> [--config dexfuscator.yml] [--profile safe|balanced|aggressive]
                        """.trim());
            }

            Path input = null;
            Path output = null;
            Path config = null;
            Profile profile = null;

            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                switch (arg) {
                    case "-o", "--output" -> output = Path.of(requireValue(args, ++i, arg));
                    case "--config" -> config = Path.of(requireValue(args, ++i, arg));
                    case "--profile" -> profile = Profile.parse(requireValue(args, ++i, arg));
                    default -> {
                        if (arg.startsWith("-")) {
                            throw new DexfuscatorException("unknown option: " + arg);
                        }
                        if (input != null) {
                            throw new DexfuscatorException("only one input jar may be supplied");
                        }
                        input = Path.of(arg);
                    }
                }
            }

            if (input == null) {
                throw new DexfuscatorException("missing input jar");
            }
            if (output == null) {
                throw new DexfuscatorException("missing output jar; use -o <output.jar>");
            }
            return new CliOptions(input, output, config, profile);
        }

        private static String requireValue(String[] args, int index, String option) {
            if (index >= args.length) {
                throw new DexfuscatorException("missing value for " + option);
            }
            return args[index];
        }
    }
}

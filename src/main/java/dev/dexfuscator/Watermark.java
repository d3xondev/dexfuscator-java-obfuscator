package dev.dexfuscator;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import org.objectweb.asm.Attribute;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ByteVector;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

final class Watermark {
    private static final String ENTRY = "META-INF/.dexfuscator";
    private static final String WATERMARK_ENTRY = "META-INF/.dexfuscator.watermark";

    private Watermark() {
    }

    static WatermarkPayload loadPayload(DexfuscatorConfig config) {
        if (!config.watermark().enabled()) {
            return WatermarkPayload.create(config.watermark().owner(), "");
        }
        String text = config.watermark().owner();
        String file = config.watermark().file();
        if (file != null && !file.isBlank()) {
            Path path = Path.of(file);
            if (Files.isRegularFile(path)) {
                try {
                    text = Files.readString(path, StandardCharsets.UTF_8);
                } catch (java.io.IOException e) {
                    throw new DexfuscatorException("failed to read watermark file: " + path, e);
                }
            }
        }
        return WatermarkPayload.create(config.watermark().owner(), text);
    }

    static void addJarWatermark(JarContent jar, DexfuscatorConfig config, MappingPlan mappings, WatermarkPayload payload) {
        if (!config.watermark().enabled()) {
            return;
        }
        String metadata = "tool=Dexfuscator\n"
                + "version=0.1.0\n"
                + "owner=" + config.watermark().owner() + "\n"
                + "watermarkFile=" + config.watermark().file() + "\n"
                + "watermarkHash=" + payload.hash() + "\n"
                + "timestamp=" + Instant.now() + "\n"
                + "signature=" + sha256(mappings.mappingText() + payload.hash()) + "\n";
        jar.put(ENTRY, metadata.getBytes(StandardCharsets.UTF_8));
        jar.put(WATERMARK_ENTRY, payload.text().getBytes(StandardCharsets.UTF_8));
    }

    static byte[] addClassWatermark(byte[] classBytes, WatermarkPayload payload) {
        ClassReader reader = new ClassReader(classBytes);
        ClassWriter writer = new ClassWriter(reader, 0);
        ClassVisitor visitor = new ClassVisitor(Opcodes.ASM9, writer) {
            @Override
            public void visitEnd() {
                AnnotationVisitor annotation = super.visitAnnotation("Ldev/dexfuscator/Watermarked;", false);
                annotation.visit("protectedBy", "Dexfuscator");
                annotation.visit("hash", payload.hash());
                annotation.visitEnd();
                String[] lines = payload.text().split("\\R", -1);
                for (int i = 0; i < lines.length; i++) {
                    FieldVisitor field = super.visitField(
                            Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                            "dexfuscator" + String.format("%03d", i),
                            "Ljava/lang/String;",
                            null,
                            lines[i]);
                    field.visitEnd();
                }
                MethodVisitor method = super.visitMethod(
                        Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
                        "dex$watermark",
                        "()V",
                        null,
                        null);
                method.visitCode();
                for (String line : lines) {
                    method.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
                    method.visitLdcInsn(line);
                    method.visitMethodInsn(
                            Opcodes.INVOKEVIRTUAL,
                            "java/io/PrintStream",
                            "println",
                            "(Ljava/lang/String;)V",
                            false);
                }
                method.visitInsn(Opcodes.RETURN);
                method.visitMaxs(2, 0);
                method.visitEnd();
                super.visitAttribute(new DexAttribute(payload.markerBytes()));
                super.visitEnd();
            }
        };
        reader.accept(visitor, new Attribute[] { new DexAttribute() }, 0);
        return writer.toByteArray();
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static final class DexAttribute extends Attribute {
        private final byte[] payload;

        DexAttribute() {
            this("dex".getBytes(StandardCharsets.UTF_8));
        }

        DexAttribute(byte[] payload) {
            super("Dexfuscator");
            this.payload = payload.clone();
        }

        @Override
        protected Attribute read(
                ClassReader classReader,
                int offset,
                int length,
                char[] charBuffer,
                int codeAttributeOffset,
                Label[] labels) {
            byte[] bytes = new byte[length];
            System.arraycopy(classReader.b, offset, bytes, 0, length);
            return new DexAttribute(bytes);
        }

        @Override
        protected ByteVector write(
                ClassWriter classWriter,
                byte[] code,
                int codeLength,
                int maxStack,
                int maxLocals) {
            return new ByteVector().putByteArray(payload, 0, payload.length);
        }
    }
}

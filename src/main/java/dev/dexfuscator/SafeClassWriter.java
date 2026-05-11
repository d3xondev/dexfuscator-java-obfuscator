package dev.dexfuscator;

import java.util.List;
import java.util.Map;
import org.objectweb.asm.ClassWriter;

final class SafeClassWriter extends ClassWriter {
    private final Map<String, ClassInfo> hierarchy;

    SafeClassWriter(int flags) {
        this(flags, Map.of());
    }

    SafeClassWriter(int flags, Map<String, ClassInfo> hierarchy) {
        super(flags);
        this.hierarchy = hierarchy;
    }

    @Override
    protected String getCommonSuperClass(String type1, String type2) {
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        try {
            Class<?> class1 = Class.forName(type1.replace('/', '.'), false, loader);
            Class<?> class2 = Class.forName(type2.replace('/', '.'), false, loader);
            if (class1.isAssignableFrom(class2)) {
                return type1;
            }
            if (class2.isAssignableFrom(class1)) {
                return type2;
            }
            if (class1.isInterface() || class2.isInterface()) {
                return "java/lang/Object";
            }
            do {
                class1 = class1.getSuperclass();
            } while (class1 != null && !class1.isAssignableFrom(class2));
            return class1 == null ? "java/lang/Object" : class1.getName().replace('.', '/');
        } catch (ClassNotFoundException | LinkageError e) {
            if (type1.startsWith("java/") && type2.startsWith("java/")) {
                throw new DexfuscatorException("failed to resolve JDK frame types: " + type1 + ", " + type2, e);
            }
        }
        if (isAssignableFrom(type1, type2)) {
            return type1;
        }
        if (isAssignableFrom(type2, type1)) {
            return type2;
        }
        ClassInfo class1 = hierarchy.get(type1);
        ClassInfo class2 = hierarchy.get(type2);
        if ((class1 != null && class1.interfaceClass()) || (class2 != null && class2.interfaceClass())) {
            return "java/lang/Object";
        }
        String current = type1;
        while (current != null) {
            current = superName(current);
            if (current != null && isAssignableFrom(current, type2)) {
                return current;
            }
        }
        return "java/lang/Object";
    }

    private boolean isAssignableFrom(String target, String source) {
        if (target.equals(source) || target.equals("java/lang/Object")) {
            return true;
        }
        ClassInfo sourceInfo = hierarchy.get(source);
        if (sourceInfo == null) {
            return false;
        }
        for (String interfaceName : sourceInfo.interfaces()) {
            if (isAssignableFrom(target, interfaceName)) {
                return true;
            }
        }
        String superName = sourceInfo.superName();
        return superName != null && isAssignableFrom(target, superName);
    }

    private String superName(String type) {
        ClassInfo info = hierarchy.get(type);
        return info == null ? null : info.superName();
    }

    record ClassInfo(String superName, List<String> interfaces, boolean interfaceClass) {
    }
}

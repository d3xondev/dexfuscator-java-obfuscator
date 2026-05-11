package dev.dexfuscator.runtime;

import java.lang.invoke.MethodType;
import java.lang.reflect.Method;

public final class InvokeVault {
    private InvokeVault() {
    }

    public static Object s(String op, int os, String np, int ns, String dp, int ds, Object[] args) {
        try {
            Class<?> owner = Class.forName(StringVault.a(op, os).replace('/', '.'));
            MethodType type = MethodType.fromMethodDescriptorString(StringVault.a(dp, ds), owner.getClassLoader());
            Method method = owner.getMethod(StringVault.a(np, ns), type.parameterArray());
            return method.invoke(null, args);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static Object v(Object target, String op, int os, String np, int ns, String dp, int ds, Object[] args) {
        try {
            Class<?> owner = Class.forName(StringVault.a(op, os).replace('/', '.'));
            MethodType type = MethodType.fromMethodDescriptorString(StringVault.a(dp, ds), owner.getClassLoader());
            Method method = owner.getMethod(StringVault.a(np, ns), type.parameterArray());
            return method.invoke(target, args);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}

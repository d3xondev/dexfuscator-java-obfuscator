package dev.dexfuscator;

import org.objectweb.asm.commons.Remapper;

final class DexRemapper extends Remapper {
    private final MappingPlan mappings;

    DexRemapper(MappingPlan mappings) {
        this.mappings = mappings;
    }

    @Override
    public String map(String internalName) {
        return mappings.classes().getOrDefault(internalName, internalName);
    }

    @Override
    public String mapFieldName(String owner, String name, String descriptor) {
        String mapped = mappings.mapField(owner, name, descriptor);
        return mapped == null ? name : mapped;
    }

    @Override
    public String mapMethodName(String owner, String name, String descriptor) {
        String mapped = mappings.mapMethod(owner, name, descriptor);
        return mapped == null ? name : mapped;
    }
}

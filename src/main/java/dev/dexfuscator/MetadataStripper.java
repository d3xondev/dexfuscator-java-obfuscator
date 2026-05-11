package dev.dexfuscator;

import java.util.Iterator;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InnerClassNode;

final class MetadataStripper {
    void stripObviousLibraryMetadata(ClassNode node, Profile profile) {
        if (profile != Profile.AGGRESSIVE || node.innerClasses == null) {
            return;
        }
        Iterator<InnerClassNode> iterator = node.innerClasses.iterator();
        while (iterator.hasNext()) {
            InnerClassNode inner = iterator.next();
            if (inner.name != null && inner.name.startsWith("java/net/http/")) {
                iterator.remove();
            }
        }
    }
}

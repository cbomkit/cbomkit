package org.cbomkit.cli.detect;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.INode;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;

/** The nodes found in one file so far and the lines that already belong to one of them. */
public final class Findings {
    @Nonnull private final List<INode> nodes = new ArrayList<>();
    @Nonnull private final BitSet claimed = new BitSet();
    private boolean wholeFile;

    public void add(@Nonnull INode node) {
        nodes.add(node);
    }

    /** Marks the one-based lines from {@code first} through {@code last} as reported. */
    public void claim(int first, int last) {
        claimed.set(first, last + 1);
    }

    /** Marks the whole file as reported, e.g. when it is a single binary certificate. */
    public void claimFile() {
        wholeFile = true;
    }

    public boolean claimed(int line) {
        return wholeFile || claimed.get(line);
    }

    @Nonnull
    public List<INode> nodes() {
        return List.copyOf(nodes);
    }
}

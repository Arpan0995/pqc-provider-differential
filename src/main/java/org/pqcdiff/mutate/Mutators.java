package org.pqcdiff.mutate;

import java.util.ArrayList;
import java.util.List;

/**
 * Structure-aware byte-level mutations of an encoded cryptographic artifact
 * (ciphertext, signature, or key). Each mutation targets a distinct class of
 * decoder robustness, following the approach of the pqc-decode-fuzzing corpus.
 *
 * The mutations are deterministic given the input so every provider sees the
 * byte-identical mutant, which is what makes the accept/reject comparison a
 * valid differential test.
 */
public final class Mutators {

    public record Mutant(String name, byte[] bytes) {}

    private Mutators() {}

    public static List<Mutant> all(byte[] valid) {
        List<Mutant> m = new ArrayList<>();
        m.add(new Mutant("flip-first-bit", flipBit(valid, 0)));
        m.add(new Mutant("flip-mid-bit", flipBit(valid, valid.length * 8 / 2)));
        m.add(new Mutant("flip-last-bit", flipBit(valid, valid.length * 8 - 1)));
        m.add(new Mutant("high-bit-first-byte", orByte(valid, 0, 0x80)));
        m.add(new Mutant("zero-all", zeros(valid.length)));
        m.add(new Mutant("ones-all", ones(valid.length)));
        m.add(new Mutant("truncate-1", truncate(valid, valid.length - 1)));
        m.add(new Mutant("truncate-half", truncate(valid, valid.length / 2)));
        m.add(new Mutant("extend-1", extend(valid, 1)));
        m.add(new Mutant("extend-block", extend(valid, 32)));
        m.add(new Mutant("empty", new byte[0]));
        return m;
    }

    private static byte[] flipBit(byte[] in, int bitIndex) {
        byte[] out = in.clone();
        int byteIndex = bitIndex / 8;
        if (byteIndex < out.length) {
            out[byteIndex] ^= (1 << (bitIndex % 8));
        }
        return out;
    }

    private static byte[] orByte(byte[] in, int idx, int mask) {
        byte[] out = in.clone();
        if (idx < out.length) {
            out[idx] |= (byte) mask;
        }
        return out;
    }

    private static byte[] zeros(int n) {
        return new byte[n];
    }

    private static byte[] ones(int n) {
        byte[] out = new byte[n];
        java.util.Arrays.fill(out, (byte) 0xFF);
        return out;
    }

    private static byte[] truncate(byte[] in, int len) {
        return java.util.Arrays.copyOf(in, Math.max(0, len));
    }

    private static byte[] extend(byte[] in, int extra) {
        byte[] out = java.util.Arrays.copyOf(in, in.length + extra);
        for (int i = in.length; i < out.length; i++) {
            out[i] = (byte) 0xA5;
        }
        return out;
    }
}

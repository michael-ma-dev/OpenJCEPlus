/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Prints timing numbers for AES-CBC on the z fast path so two SDKs can be compared directly.
 * Run it once with each SDK's own java and compare the RESULT lines:
 *
 *   $SDK/bin/java -Xmx512m -XX:MaxDirectMemorySize=256m --add-modules openjceplus \
 *       tmp/PerformanceProbe.java
 *
 * Three cases per payload size (16, 1024 and 32768 bytes, 128-bit key):
 *   lifecycle  getInstance + init + doFinal on a new cipher, then discard it. This is the case the
 *              optimization can change: every new cipher allocates a direct buffer (6144 bytes in
 *              the old code, 128 in the optimized code) that is only freed after a GC.
 *   encrypt    doFinal on one reused cipher. Control: expected to be the same on both SDKs.
 *   decrypt    same for decrypt. Control.
 *
 * Each case runs ROUNDS timed rounds. The median ns/op is reported (the median is less
 * sensitive to one noisy round than the mean). Rounds are time based, so a faster SDK performs
 * more operations and creates more garbage in the same time. The GC numbers are therefore
 * reported per million operations, which makes them comparable between SDKs.
 */
public class PerformanceProbe {

    private static final String TRANSFORMATION = "AES/CBC/NoPadding";
    private static final int[] PAYLOAD_SIZES = {16, 1024, 32768};
    private static final int KIND_LIFECYCLE = 0;
    private static final int KIND_ENCRYPT = 1;
    private static final int KIND_DECRYPT = 2;
    private static final String[] KIND_NAMES = {"lifecycle", "encrypt", "decrypt"};
    private static final int WARMUP_ROUNDS = 3;
    private static final int ROUNDS = 5;
    private static final long ROUND_NANOS = 3_000_000_000L;

    private static Provider provider;
    private static SecretKeySpec key;
    private static IvParameterSpec iv;
    private static Cipher encryptCipher;
    private static Cipher decryptCipher;
    private static byte[] plaintext;
    private static byte[] ciphertext;
    private static byte[] output;
    // Keeps the JIT from removing the work whose result is otherwise unused.
    private static int sink;
    // Number of operations done by the most recent runRound call.
    private static long lastRoundOps;

    public static void main(String[] args) throws Exception {
        provider = (Provider) Class.forName("com.ibm.crypto.plus.provider.OpenJCEPlus")
                .getDeclaredConstructor().newInstance();

        SecureRandom random = new SecureRandom();
        byte[] keyBytes = new byte[16];
        byte[] ivBytes = new byte[16];
        random.nextBytes(keyBytes);
        random.nextBytes(ivBytes);
        key = new SecretKeySpec(keyBytes, "AES");
        iv = new IvParameterSpec(ivBytes);

        System.out.println("java.home       = " + System.getProperty("java.home"));
        System.out.println("java.vm.version = " + System.getProperty("java.vm.version"));
        System.out.println("os.arch         = " + System.getProperty("os.arch"));
        System.out.println("provider        = " + provider.getClass().getName() + " in "
                + provider.getClass().getModule());
        System.out.println("rounds          = " + ROUNDS + " x " + ROUND_NANOS / 1_000_000_000L
                + " s per case");
        System.out.println();

        for (int payloadSize : PAYLOAD_SIZES) {
            setUpPayload(random, payloadSize);
            for (int kind = 0; kind < KIND_NAMES.length; kind++) {
                measure(kind, payloadSize);
            }
        }
        System.out.println("sink = " + sink);
    }

    private static void setUpPayload(SecureRandom random, int payloadSize) throws Exception {
        plaintext = new byte[payloadSize];
        random.nextBytes(plaintext);
        output = new byte[payloadSize];

        encryptCipher = Cipher.getInstance(TRANSFORMATION, provider);
        encryptCipher.init(Cipher.ENCRYPT_MODE, key, iv);
        ciphertext = encryptCipher.doFinal(plaintext);
        decryptCipher = Cipher.getInstance(TRANSFORMATION, provider);
        decryptCipher.init(Cipher.DECRYPT_MODE, key, iv);
    }

    private static void measure(int kind, int payloadSize) throws Exception {
        for (int i = 0; i < WARMUP_ROUNDS; i++) {
            runRound(kind);
        }
        System.gc();
        Thread.sleep(500);

        long gcCountBefore = gcCount();
        long gcMillisBefore = gcMillis();
        double[] nsPerOp = new double[ROUNDS];
        long totalOps = 0;
        for (int i = 0; i < ROUNDS; i++) {
            nsPerOp[i] = runRound(kind);
            totalOps += lastRoundOps;
        }
        long gcCount = gcCount() - gcCountBefore;
        long gcMillis = gcMillis() - gcMillisBefore;
        double perMillionOps = 1_000_000.0 / totalOps;

        Arrays.sort(nsPerOp);
        String prefix = "RESULT " + KIND_NAMES[kind] + "_" + payloadSize + "B";
        System.out.println(prefix + "_median_ns_per_op = " + Math.round(nsPerOp[ROUNDS / 2]));
        System.out.println(prefix + "_min_ns_per_op = " + Math.round(nsPerOp[0]));
        System.out.println(prefix + "_max_ns_per_op = " + Math.round(nsPerOp[ROUNDS - 1]));
        System.out.println(prefix + "_ops = " + totalOps);
        System.out.println(prefix + "_gc_count_per_million_ops = "
                + String.format("%.2f", gcCount * perMillionOps));
        System.out.println(prefix + "_gc_ms_per_million_ops = "
                + String.format("%.2f", gcMillis * perMillionOps));
    }

    // Runs the operation for ROUND_NANOS and returns the average ns per operation.
    private static double runRound(int kind) throws Exception {
        long start = System.nanoTime();
        long ops = 0;
        long elapsed;
        do {
            for (int i = 0; i < 64; i++) {
                sink += operation(kind);
            }
            ops += 64;
            elapsed = System.nanoTime() - start;
        } while (elapsed < ROUND_NANOS);
        lastRoundOps = ops;
        return elapsed / (double) ops;
    }

    private static int operation(int kind) throws Exception {
        if (kind == KIND_LIFECYCLE) {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION, provider);
            cipher.init(Cipher.ENCRYPT_MODE, key, iv);
            return cipher.doFinal(plaintext)[0];
        } else if (kind == KIND_ENCRYPT) {
            return encryptCipher.doFinal(plaintext, 0, plaintext.length, output, 0);
        }
        return decryptCipher.doFinal(ciphertext, 0, ciphertext.length, output, 0);
    }

    private static long gcCount() {
        long total = 0;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            total += gc.getCollectionCount();
        }
        return total;
    }

    private static long gcMillis() {
        long total = 0;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            total += gc.getCollectionTime();
        }
        return total;
    }
}

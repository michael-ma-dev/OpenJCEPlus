/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

import java.lang.management.BufferPoolMXBean;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.ref.Reference;
import java.security.Provider;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Prints memory and allocation numbers for AES-CBC ciphers so two SDKs can be compared directly.
 * Run it once with each SDK's own java and compare the RESULT lines:
 *
 *   $SDK/bin/java -Xmx512m -XX:MaxDirectMemorySize=256m --add-modules openjceplus \
 *       tmp/DirectMemoryProbe.java
 *
 * On the z fast path (CPACF) each live cipher holds a direct buffer: about 6144 bytes in the old
 * code and 128 in the optimized code.
 */
public class DirectMemoryProbe {

    private static final String TRANSFORMATION = "AES/CBC/NoPadding";
    private static final int WARMUP_CIPHERS = 5_000;
    private static final int LIVE_CIPHERS = 2_000;
    private static final int CHURN_CIPHERS = 200_000;

    public static void main(String[] args) throws Exception {
        Provider provider = (Provider) Class.forName("com.ibm.crypto.plus.provider.OpenJCEPlus")
                .getDeclaredConstructor().newInstance();

        SecureRandom random = new SecureRandom();
        byte[] keyBytes = new byte[16];
        byte[] ivBytes = new byte[16];
        random.nextBytes(keyBytes);
        random.nextBytes(ivBytes);
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        IvParameterSpec iv = new IvParameterSpec(ivBytes);
        byte[] data = new byte[16];

        System.out.println("java.home       = " + System.getProperty("java.home"));
        System.out.println("java.vm.version = " + System.getProperty("java.vm.version"));
        System.out.println("os.arch         = " + System.getProperty("os.arch"));
        System.out.println("provider        = " + provider.getClass().getName() + " in "
                + provider.getClass().getModule());
        System.out.println("max heap (MB)   = " + Runtime.getRuntime().maxMemory() / (1024 * 1024));

        BufferPoolMXBean direct = null;
        for (BufferPoolMXBean pool : ManagementFactory.getPlatformMXBeans(BufferPoolMXBean.class)) {
            if (pool.getName().equals("direct")) {
                direct = pool;
            }
        }
        com.sun.management.ThreadMXBean threads =
                (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        long threadId = Thread.currentThread().threadId();

        // Warm up the JIT and provider code paths, then drop everything and settle.
        for (int i = 0; i < WARMUP_CIPHERS; i++) {
            createAndUse(provider, key, iv, data);
        }
        settle();

        // Phase 1: footprint of ciphers that stay alive, like many concurrent connections.
        long directBefore = direct.getMemoryUsed();
        long buffersBefore = direct.getCount();
        long heapBefore = threads.getThreadAllocatedBytes(threadId);
        Cipher[] live = new Cipher[LIVE_CIPHERS];
        for (int i = 0; i < LIVE_CIPHERS; i++) {
            live[i] = createAndUse(provider, key, iv, data);
        }
        long heapAfter = threads.getThreadAllocatedBytes(threadId);
        long directAfter = direct.getMemoryUsed();
        long buffersAfter = direct.getCount();
        Reference.reachabilityFence(live);

        long directPerCipher = (directAfter - directBefore) / LIVE_CIPHERS;
        System.out.println();
        System.out.println("RESULT direct_bytes_per_live_cipher = " + directPerCipher);
        System.out.println("RESULT direct_buffers_per_live_cipher = "
                + ((buffersAfter - buffersBefore) / (double) LIVE_CIPHERS));
        System.out.println("RESULT heap_bytes_per_cipher = "
                + ((heapAfter - heapBefore) / LIVE_CIPHERS));
        live = null;
        settle();

        // Phase 2: churn. Create and drop many ciphers. Direct buffers are only released after a
        // GC, so large buffers reach MaxDirectMemorySize and force full GCs.
        long gcCountBefore = 0;
        long gcMillisBefore = 0;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            gcCountBefore += gc.getCollectionCount();
            gcMillisBefore += gc.getCollectionTime();
        }
        for (int i = 0; i < CHURN_CIPHERS; i++) {
            createAndUse(provider, key, iv, data);
        }
        long gcCount = 0;
        long gcMillis = 0;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            gcCount += gc.getCollectionCount();
            gcMillis += gc.getCollectionTime();
        }
        System.out.println("RESULT churn_ciphers = " + CHURN_CIPHERS);
        System.out.println("RESULT churn_gc_count = " + (gcCount - gcCountBefore));
        System.out.println("RESULT churn_gc_ms = " + (gcMillis - gcMillisBefore));
    }

    private static Cipher createAndUse(Provider provider, SecretKeySpec key, IvParameterSpec iv,
            byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION, provider);
        cipher.init(Cipher.ENCRYPT_MODE, key, iv);
        cipher.doFinal(data);
        return cipher;
    }

    // Direct buffers are released by cleaners that run after a GC, so give them time to finish.
    private static void settle() throws InterruptedException {
        for (int i = 0; i < 3; i++) {
            System.gc();
            Thread.sleep(200);
        }
    }
}

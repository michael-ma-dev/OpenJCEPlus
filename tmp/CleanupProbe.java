/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

import com.ibm.crypto.plus.provider.OpenJCEPlus;
import com.ibm.crypto.plus.provider.PrimitiveWrapper;
import com.ibm.crypto.plus.provider.base.Padding;
import com.ibm.crypto.plus.provider.base.SymmetricCipher;
import java.lang.ref.Reference;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Checks that the AES-CBC z fast path wipes key material, and prints one PASS or FAIL line per
 * check so two SDKs can be compared directly. Run it once with each SDK's own java:
 *
 *   $SDK/bin/java --add-modules openjceplus \
 *       --add-exports openjceplus/com.ibm.crypto.plus.provider.base=ALL-UNNAMED \
 *       --add-opens openjceplus/com.ibm.crypto.plus.provider.base=ALL-UNNAMED \
 *       tmp/CleanupProbe.java
 *
 * Expected: the old code prints FAIL for every check, the optimized code prints PASS for every check.
 *
 * What each check means:
 *   native_buffer_wiped_after_gc    the whole direct buffer (key and IV included) is zero once
 *                                   the cipher is garbage collected
 *   heap_copies_wiped_after_gc      the Java heap copies of key, IV and IV+key are zeroed once the
 *                                   cipher is garbage collected
 *   heap_copies_wiped_on_second_init    the copies made by the first init are zeroed when init
 *                                       is called a second time
 *
 * The GC based checks depend on the JVM actually collecting the cipher, so a FAIL there that
 * also shows on the optimized SDK is worth rerunning once before drawing a conclusion.
 */
public class CleanupProbe {

    private static final int AES_KEY_BYTES = 16;
    private static final int IV_BYTES = 16;
    private static final int GC_ATTEMPTS = 100;
    private static final long GC_WAIT_MILLIS = 100;

    private static final SecureRandom random = new SecureRandom();
    private static OpenJCEPlus provider;

    public static void main(String[] args) throws Exception {
        provider = new OpenJCEPlus();

        System.out.println("java.home       = " + System.getProperty("java.home"));
        System.out.println("os.arch         = " + System.getProperty("os.arch"));
        System.out.println("provider        = " + provider.getClass().getName() + " in "
                + provider.getClass().getModule());

        if (!newCipher().getHardwareSupportStatus()) {
            System.out.println("NOTE: z fast path is not available here, so there is "
                    + "nothing to check.");
            return;
        }

        report("native_buffer_wiped_after_gc", nativeBufferWipedAfterGc());
        report("heap_copies_wiped_after_gc", heapCopiesWipedAfterGc());
        report("heap_copies_wiped_on_second_init", heapCopiesWipedOnSecondInit());
    }

    private static boolean nativeBufferWipedAfterGc() throws Exception {
        byte[] key = randomBytes(AES_KEY_BYTES);
        byte[] iv = randomBytes(IV_BYTES);
        SymmetricCipher cipher = newCipher();
        cipher.initCipherEncrypt(key, iv);
        ByteBuffer buffer = parameterBuffer(cipher);
        byte[] afterInit = snapshot(buffer);
        boolean dataPresent = contains(afterInit, key) && contains(afterInit, iv);
        Reference.reachabilityFence(cipher);
        cipher = null;
        if (!dataPresent) {
            return fail("key and IV were not both in the native buffer after init");
        }
        for (int i = 0; i < GC_ATTEMPTS; i++) {
            System.gc();
            Thread.sleep(GC_WAIT_MILLIS);
            if (allZero(snapshot(buffer))) {
                return true;
            }
        }
        return false;
    }

    private static boolean heapCopiesWipedAfterGc() throws Exception {
        SymmetricCipher cipher = newCipher();
        cipher.initCipherEncrypt(randomBytes(AES_KEY_BYTES), randomBytes(IV_BYTES));
        byte[][] copies = {readByteArrayField(cipher, "reinitKey"),
                readByteArrayField(cipher, "reinitIV"),
                readByteArrayField(cipher, "reinitIVAndKey")};
        boolean hasData = !allZero(copies[0]) && !allZero(copies[1]) && !allZero(copies[2]);
        Reference.reachabilityFence(cipher);
        cipher = null;
        if (!hasData) {
            return fail("a heap copy held no data after init");
        }
        for (int i = 0; i < GC_ATTEMPTS; i++) {
            System.gc();
            Thread.sleep(GC_WAIT_MILLIS);
            if (allZero(copies[0]) && allZero(copies[1]) && allZero(copies[2])) {
                return true;
            }
        }
        return false;
    }

    private static boolean heapCopiesWipedOnSecondInit() throws Exception {
        SymmetricCipher cipher = newCipher();
        cipher.initCipherEncrypt(randomBytes(AES_KEY_BYTES), randomBytes(IV_BYTES));
        byte[] oldKey = readByteArrayField(cipher, "reinitKey");
        byte[] oldIv = readByteArrayField(cipher, "reinitIV");
        byte[] oldIvAndKey = readByteArrayField(cipher, "reinitIVAndKey");
        if (allZero(oldKey) || allZero(oldIv) || allZero(oldIvAndKey)) {
            return fail("heap copies held no data after init");
        }

        cipher.initCipherEncrypt(randomBytes(AES_KEY_BYTES), randomBytes(IV_BYTES));

        return allZero(oldKey) && allZero(oldIv) && allZero(oldIvAndKey);
    }

    private static void report(String name, boolean passed) {
        System.out.println("RESULT " + name + " = " + (passed ? "PASS" : "FAIL"));
    }

    private static boolean fail(String reason) {
        System.out.println("NOTE: check could not run: " + reason);
        return false;
    }

    private static SymmetricCipher newCipher() throws Exception {
        return SymmetricCipher.getInstanceAES("CBC", Padding.PKCS5Padding, AES_KEY_BYTES,
                provider, "AES");
    }

    private static ByteBuffer parameterBuffer(SymmetricCipher cipher) throws Exception {
        // SymmetricCipher.parametersBuffer is a FastJNIBuffer, which wraps a direct ByteBuffer.
        Field bufferField = SymmetricCipher.class.getDeclaredField("parametersBuffer");
        bufferField.setAccessible(true);
        Object fastJniBuffer = bufferField.get(cipher);
        Field byteBufferField = fastJniBuffer.getClass().getDeclaredField("byteBuffer");
        byteBufferField.setAccessible(true);
        return (ByteBuffer) byteBufferField.get(fastJniBuffer);
    }

    private static byte[] readByteArrayField(SymmetricCipher cipher, String name)
            throws Exception {
        Field field = SymmetricCipher.class.getDeclaredField(name);
        field.setAccessible(true);
        Object value = field.get(cipher);
        // The field is a byte[] in the old code and a PrimitiveWrapper.ByteArray in the new code.
        if (value instanceof PrimitiveWrapper.ByteArray) {
            return ((PrimitiveWrapper.ByteArray) value).getValue();
        }
        return (byte[]) value;
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    private static byte[] snapshot(ByteBuffer buffer) {
        byte[] copy = new byte[buffer.capacity()];
        buffer.get(0, copy);
        return copy;
    }

    private static boolean allZero(byte[] data) {
        for (int i = 0; i < data.length; i++) {
            if (data[i] != 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            int j = 0;
            while (j < needle.length && haystack[i + j] == needle[j]) {
                j++;
            }
            if (j == needle.length) {
                return true;
            }
        }
        return false;
    }
}

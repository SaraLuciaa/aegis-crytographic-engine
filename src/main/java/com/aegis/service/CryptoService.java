package com.aegis.service;

import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Arrays;

@Service
public class CryptoService {

    private static final String KEY_DERIVATION_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String SYMMETRIC_ALGORITHM = "AES/GCM/NoPadding";
    private static final String HASH_ALGORITHM = "SHA-256";
    
    private static final int ITERATIONS = 100000;
    private static final int KEY_LENGTH = 256; // bits
    private static final int SALT_LENGTH = 16; // bytes
    private static final int IV_LENGTH = 12; // bytes for GCM
    private static final int HASH_LENGTH = 32; // bytes for SHA-256
    private static final int TAG_LENGTH = 128; // bits for GCM tag

    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * Exception thrown when decryption fails due to incorrect password or tampered data.
     */
    public static class CryptographicException extends Exception {
        public CryptographicException(String message) {
            super(message);
        }
        public CryptographicException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Exception thrown specifically when the SHA-256 integrity check fails.
     */
    public static class IntegrityViolationException extends CryptographicException {
        public IntegrityViolationException(String message) {
            super(message);
        }
    }

    /**
     * Encrypts plaintext bytes using AES-GCM-256 with a derived key from the password.
     * Packaging format: [Salt (16 bytes)] + [IV (12 bytes)] + [SHA-256 Hash (32 bytes)] + [Ciphertext]
     *
     * @param plainText The original file bytes.
     * @param password  The key derivation password.
     * @return The packaged encrypted bytes.
     * @throws Exception if cryptographic operation fails.
     */
    public byte[] encrypt(byte[] plainText, char[] password) throws Exception {
        byte[] salt = new byte[SALT_LENGTH];
        byte[] iv = new byte[IV_LENGTH];
        
        // Generate random salt and IV
        secureRandom.nextBytes(salt);
        secureRandom.nextBytes(iv);

        // 1. Compute SHA-256 of the original plaintext
        MessageDigest md = MessageDigest.getInstance(HASH_ALGORITHM);
        byte[] originalHash = md.digest(plainText);

        byte[] keyBytes = null;
        try {
            // 2. Derive AES key from password and salt
            keyBytes = deriveKey(password, salt);
            SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "AES");

            // 3. Encrypt plaintext
            Cipher cipher = Cipher.getInstance(SYMMETRIC_ALGORITHM);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, parameterSpec);
            byte[] cipherText = cipher.doFinal(plainText);

            // 4. Pack into final binary array
            try (ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
                baos.write(salt);
                baos.write(iv);
                baos.write(originalHash);
                baos.write(cipherText);
                return baos.toByteArray();
            }
        } finally {
            // Clean sensitive key material from memory
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
        }
    }

    /**
     * Decrypts a packaged encrypted byte array, verifies integrity using SHA-256,
     * and returns the original plaintext.
     *
     * @param packagedBytes The packaged [Salt] + [IV] + [Hash] + [Ciphertext] bytes.
     * @param password      The password to derive the key.
     * @return The original decrypted plaintext bytes.
     * @throws CryptographicException if decryption or integrity validation fails.
     */
    public byte[] decrypt(byte[] packagedBytes, char[] password) throws CryptographicException {
        int headerLength = SALT_LENGTH + IV_LENGTH + HASH_LENGTH;
        if (packagedBytes == null || packagedBytes.length < headerLength) {
            throw new CryptographicException("El archivo cargado es inválido o está corrupto.");
        }

        // 1. Unpack headers
        byte[] salt = new byte[SALT_LENGTH];
        byte[] iv = new byte[IV_LENGTH];
        byte[] originalHash = new byte[HASH_LENGTH];
        
        System.arraycopy(packagedBytes, 0, salt, 0, SALT_LENGTH);
        System.arraycopy(packagedBytes, SALT_LENGTH, iv, 0, IV_LENGTH);
        System.arraycopy(packagedBytes, SALT_LENGTH + IV_LENGTH, originalHash, 0, HASH_LENGTH);

        int cipherTextLength = packagedBytes.length - headerLength;
        byte[] cipherText = new byte[cipherTextLength];
        System.arraycopy(packagedBytes, headerLength, cipherText, 0, cipherTextLength);

        byte[] keyBytes = null;
        byte[] decryptedBytes = null;
        try {
            // 2. Derive AES key from password and the extracted salt
            keyBytes = deriveKey(password, salt);
            SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "AES");

            // 3. Decrypt ciphertext
            Cipher cipher = Cipher.getInstance(SYMMETRIC_ALGORITHM);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, parameterSpec);
            decryptedBytes = cipher.doFinal(cipherText);

            // 4. Compute SHA-256 of decrypted plaintext and compare with original hash
            MessageDigest md = MessageDigest.getInstance(HASH_ALGORITHM);
            byte[] decryptedHash = md.digest(decryptedBytes);

            // Use MessageDigest.isEqual to prevent timing attacks
            if (!MessageDigest.isEqual(decryptedHash, originalHash)) {
                // Zero out decrypted bytes immediately if validation fails
                if (decryptedBytes != null) {
                    Arrays.fill(decryptedBytes, (byte) 0);
                }
                throw new IntegrityViolationException("Error de integridad: El archivo ha sido manipulado o la contraseña es incorrecta.");
            }

            return decryptedBytes;
        } catch (IntegrityViolationException e) {
            throw e;
        } catch (Exception e) {
            // Catching AEADBadTagException or other cipher exceptions
            if (decryptedBytes != null) {
                Arrays.fill(decryptedBytes, (byte) 0);
            }
            throw new CryptographicException("Error de descifrado: Contraseña incorrecta o datos alterados.", e);
        } finally {
            // Clean sensitive key material from memory
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
        }
    }

    /**
     * Derives a 256-bit AES key using PBKDF2 with HMAC-SHA256.
     */
    private byte[] deriveKey(char[] password, byte[] salt) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance(KEY_DERIVATION_ALGORITHM);
        KeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, KEY_LENGTH);
        try {
            SecretKey tmp = factory.generateSecret(spec);
            return tmp.getEncoded();
        } finally {
            // Clear internal buffer of PBEKeySpec
            if (spec instanceof PBEKeySpec) {
                ((PBEKeySpec) spec).clearPassword();
            }
        }
    }
}

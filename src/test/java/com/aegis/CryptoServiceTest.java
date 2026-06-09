package com.aegis;

import com.aegis.service.CryptoService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

public class CryptoServiceTest {

    private CryptoService cryptoService;

    @BeforeEach
    public void setUp() {
        cryptoService = new CryptoService();
    }

    @Test
    public void testEncryptDecryptRoundTrip() throws Exception {
        String originalText = "Este es un mensaje secreto de prueba para validar el algoritmo AES-GCM-256.";
        byte[] originalBytes = originalText.getBytes();
        char[] password = "PasswordSegura123!".toCharArray();

        // Perform encryption
        byte[] encryptedBytes = cryptoService.encrypt(originalBytes, password);
        assertNotNull(encryptedBytes);
        // Pack format: salt(16) + iv(12) + hash(32) = 60 bytes + ciphertext
        assertTrue(encryptedBytes.length > 60);

        // Perform decryption
        byte[] decryptedBytes = cryptoService.decrypt(encryptedBytes, password);
        assertNotNull(decryptedBytes);
        
        String decryptedText = new String(decryptedBytes);
        assertEquals(originalText, decryptedText);
    }

    @Test
    public void testDecryptionWithWrongPasswordThrowsException() throws Exception {
        String originalText = "Informacion Confidencial";
        byte[] originalBytes = originalText.getBytes();
        char[] correctPassword = "PasswordCorrecto".toCharArray();
        char[] wrongPassword = "PasswordIncorrecto".toCharArray();

        byte[] encryptedBytes = cryptoService.encrypt(originalBytes, correctPassword);
        
        // Attempt decryption with wrong password, should throw CryptographicException
        assertThrows(CryptoService.CryptographicException.class, () -> {
            cryptoService.decrypt(encryptedBytes, wrongPassword);
        });
    }

    @Test
    public void testDecryptionWithTamperedDataThrowsException() throws Exception {
        String originalText = "Datos de Integridad";
        byte[] originalBytes = originalText.getBytes();
        char[] password = "Password123".toCharArray();

        byte[] encryptedBytes = cryptoService.encrypt(originalBytes, password);
        
        // Tamper with the ciphertext (last byte) to trigger AEAD authentication tag failure
        encryptedBytes[encryptedBytes.length - 1] ^= 0x01;

        assertThrows(CryptoService.CryptographicException.class, () -> {
            cryptoService.decrypt(encryptedBytes, password);
        });
    }

    @Test
    public void testDecryptionWithTamperedHeaderHashThrowsIntegrityException() throws Exception {
        String originalText = "Validar integridad SHA-256";
        byte[] originalBytes = originalText.getBytes();
        char[] password = "Password123".toCharArray();

        byte[] encryptedBytes = cryptoService.encrypt(originalBytes, password);
        
        // Header structure: [Salt 16] + [IV 12] + [Hash 32]
        // Alter a byte of the original hash (starts at index 28)
        encryptedBytes[30] ^= 0x02;

        // Decryption itself should succeed in AES/GCM but fail post-decryption SHA-256 check
        assertThrows(CryptoService.IntegrityViolationException.class, () -> {
            cryptoService.decrypt(encryptedBytes, password);
        });
    }
}

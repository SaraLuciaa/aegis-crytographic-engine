package com.aegis.controller;

import com.aegis.service.CryptoService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;

@Controller
public class CryptoController {

    private final CryptoService cryptoService;

    @Autowired
    public CryptoController(CryptoService cryptoService) {
        this.cryptoService = cryptoService;
    }

    @GetMapping("/")
    public String index(Model model) {
        return "index";
    }

    @PostMapping("/encrypt")
    public ResponseEntity<?> encryptFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam("password") String password) {

        if (file.isEmpty()) {
            return errorResponse("Por favor seleccione un archivo válido para cifrar.");
        }
        if (password == null || password.isEmpty()) {
            return errorResponse("La contraseña de cifrado no puede estar vacía.");
        }

        char[] passwordChars = password.toCharArray();
        try {
            byte[] fileBytes = file.getBytes();
            byte[] encryptedBytes = cryptoService.encrypt(fileBytes, passwordChars);

            String originalName = file.getOriginalFilename();
            String safeName = sanitizeFilename(originalName != null ? originalName : "archivo");
            String outputName = safeName + ".enc";

            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + outputName + "\"")
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .body(encryptedBytes);

        } catch (Exception e) {
            return errorResponse("Error crítico durante el cifrado: " + e.getMessage());
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    @PostMapping("/decrypt")
    public ResponseEntity<?> decryptFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam("password") String password) {

        if (file.isEmpty()) {
            return errorResponse("Por favor seleccione un archivo .enc para descifrar.");
        }
        if (password == null || password.isEmpty()) {
            return errorResponse("La contraseña de descifrado no puede estar vacía.");
        }

        char[] passwordChars = password.toCharArray();
        try {
            byte[] fileBytes = file.getBytes();
            byte[] decryptedBytes = cryptoService.decrypt(fileBytes, passwordChars);

            String hashHex = HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(decryptedBytes));

            String originalName = file.getOriginalFilename();
            String outputName;
            if (originalName != null && originalName.endsWith(".enc")) {
                outputName = sanitizeFilename(originalName.substring(0, originalName.length() - 4));
            } else {
                outputName = "decrypted_" + sanitizeFilename(originalName != null ? originalName : "archivo");
            }

            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + outputName + "\"")
                    .header("X-SHA256-Hash", hashHex)
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .body(decryptedBytes);

        } catch (CryptoService.IntegrityViolationException e) {
            return errorResponse("Violación de Integridad: " + e.getMessage(), HttpStatus.UNPROCESSABLE_ENTITY);
        } catch (CryptoService.CryptographicException e) {
            return errorResponse("Contraseña incorrecta o archivo de origen manipulado.", HttpStatus.UNPROCESSABLE_ENTITY);
        } catch (Exception e) {
            return errorResponse("Error inesperado durante el descifrado: " + e.getMessage());
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    private static ResponseEntity<Map<String, String>> errorResponse(String message) {
        return errorResponse(message, HttpStatus.BAD_REQUEST);
    }

    private static ResponseEntity<Map<String, String>> errorResponse(String message, HttpStatus status) {
        return ResponseEntity.status(status)
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("error", message));
    }

    private static String sanitizeFilename(String filename) {
        return filename.replaceAll("[\"\\\\/:*?<>|\\r\\n\t]", "_");
    }
}

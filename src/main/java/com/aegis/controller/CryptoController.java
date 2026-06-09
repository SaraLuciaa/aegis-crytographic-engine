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
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.Arrays;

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
            @RequestParam("password") String password,
            RedirectAttributes redirectAttributes) {

        if (file.isEmpty()) {
            redirectAttributes.addFlashAttribute("error", "Por favor seleccione un archivo válido para cifrar.");
            return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/").build();
        }

        if (password == null || password.isEmpty()) {
            redirectAttributes.addFlashAttribute("error", "La contraseña de cifrado no puede estar vacía.");
            return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/").build();
        }

        char[] passwordChars = password.toCharArray();
        try {
            byte[] fileBytes = file.getBytes();
            byte[] encryptedBytes = cryptoService.encrypt(fileBytes, passwordChars);

            String originalName = file.getOriginalFilename();
            String outputName = (originalName != null ? originalName : "archivo") + ".enc";

            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + outputName + "\"")
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .body(encryptedBytes);

        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("error", "Error crítico durante el cifrado: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/").build();
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    @PostMapping("/decrypt")
    public ResponseEntity<?> decryptFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam("password") String password,
            RedirectAttributes redirectAttributes) {

        if (file.isEmpty()) {
            redirectAttributes.addFlashAttribute("error", "Por favor seleccione un archivo .enc para descifrar.");
            return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/").build();
        }

        if (password == null || password.isEmpty()) {
            redirectAttributes.addFlashAttribute("error", "La contraseña de descifrado no puede estar vacía.");
            return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/").build();
        }

        char[] passwordChars = password.toCharArray();
        try {
            byte[] fileBytes = file.getBytes();
            byte[] decryptedBytes = cryptoService.decrypt(fileBytes, passwordChars);

            String originalName = file.getOriginalFilename();
            String outputName;
            if (originalName != null && originalName.endsWith(".enc")) {
                outputName = originalName.substring(0, originalName.length() - 4);
            } else {
                outputName = "decrypted_" + (originalName != null ? originalName : "archivo");
            }

            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + outputName + "\"")
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .body(decryptedBytes);

        } catch (CryptoService.IntegrityViolationException e) {
            redirectAttributes.addFlashAttribute("error", "Violación de Integridad: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/").build();
        } catch (CryptoService.CryptographicException e) {
            redirectAttributes.addFlashAttribute("error", "Error de Criptografía: Contraseña incorrecta o archivo de origen manipulado.");
            return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/").build();
        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("error", "Error inesperado durante el descifrado: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/").build();
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }
}

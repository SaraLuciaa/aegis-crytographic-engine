# AEGIS 

Este repositorio contiene el código fuente de **AEGIS**, un motor monolítico web desarrollado en **Java (Spring Boot)** y **Thymeleaf** para el cifrado, descifrado y validación de integridad de archivos. 

*   **Curso:** Ciberseguridad
*   **Docente:** Juan Manuel Madrid
*   **Autoras:**
    *   Sara Lucía Díaz Puerta
    *   Mariana Agudelo
    *   Natalia Vargas

---

## 1. Arquitectura del Sistema

El proyecto está diseñado bajo un modelo de arquitectura monolítica limpia con bajo acoplamiento:

```mermaid
sequenceDiagram
    autonumber
    actor Usuario
    participant FE as Frontend (index.html)
    participant Ctrl as CryptoController
    participant Serv as CryptoService
    participant JCA as JCA (Java Cryptography Architecture)

    %% Flow 1: Encryption
    rect rgb(15, 23, 42)
        Note over Usuario, JCA: Escenario 1: Cifrado y Empaquetamiento
        Usuario->>FE: Carga archivo original y contraseña
        Usuario->>FE: Clic en "Cifrar Archivo"
        FE->>Ctrl: HTTP POST /encrypt (MultipartFile + Contraseña)
        Ctrl->>Serv: encrypt(fileBytes, password)
        activate Serv
        Serv->>JCA: Generar Salt (16 bytes) e IV (12 bytes) con SecureRandom
        Serv->>JCA: Calcular Hash SHA-256 del original con MessageDigest
        Serv->>JCA: Derivar Clave AES-256 usando PBKDF2 (100k iteraciones)
        Serv->>JCA: Cifrar archivo original con AES-GCM-256
        Serv->>Serv: Empaquetar: [Salt(16)] + [IV(12)] + [Hash(32)] + [Ciphertext]
        Serv-->>Ctrl: byte[] (Flujo binario empaquetado)
        deactivate Serv
        Ctrl-->>FE: HTTP 200 (Attachment: archivo.enc)
        FE-->>Usuario: Descarga automática de archivo cifrado
    end

    %% Flow 2: Decryption
    rect rgb(30, 27, 46)
        Note over Usuario, JCA: Escenario 2: Descifrado y Validación
        Usuario->>FE: Carga archivo.enc y contraseña
        Usuario->>FE: Clic en "Descifrar Archivo"
        FE->>Ctrl: HTTP POST /decrypt (MultipartFile + Contraseña)
        Ctrl->>Serv: decrypt(packagedBytes, password)
        activate Serv
        Serv->>Serv: Desempaquetar cabecera (Salt, IV, Hash original y Ciphertext)
        Serv->>JCA: Derivar Clave AES-256 usando Salt extraído y PBKDF2
        Serv->>JCA: Descifrar Ciphertext con AES-GCM-256 e IV extraído
        
        alt Fallo en autenticación GCM (Clave incorrecta o datos alterados)
            JCA-->>Serv: Lanzar AEADBadTagException / CryptographicException
            Serv-->>Ctrl: Lanzar CryptographicException
            Ctrl-->>FE: HTTP Redirect / con Flash Error
            FE-->>Usuario: Muestra banner "Alerta de Seguridad"
        else Descifrado Exitoso de AES
            Serv->>JCA: Calcular Hash SHA-256 de los bytes descifrados
            Serv->>JCA: Comparar hash recién calculado contra el original (MessageDigest.isEqual)
            alt Validación de SHA-256 Falla (Integridad violada)
                Serv-->>Ctrl: Lanzar IntegrityViolationException
                Ctrl-->>FE: HTTP Redirect / con Flash Error
                FE-->>Usuario: Muestra banner "Error de Integridad"
            else Validación de SHA-256 Exitosa
                Serv-->>Ctrl: byte[] (Bytes originales descifrados)
                deactivate Serv
                Ctrl-->>FE: HTTP 200 (Attachment: archivo_descifrado)
                FE-->>Usuario: Descarga automática de archivo original limpio
            end
        end
    end
```

### Estructura de Clases Principales
*   **[AegisApplication](./src/main/java/com/aegis/AegisApplication.java):** Clase principal y punto de partida de la aplicación Spring Boot.
*   **[CryptoController](./src/main/java/com/aegis/controller/CryptoController.java):** Controlador de presentación que expone las rutas `/encrypt` y `/decrypt`, maneja la carga de archivos (`MultipartFile`), realiza la conversión segura de parámetros y gestiona las respuestas HTTP como descargas adjuntas (`Content-Disposition`).
*   **[CryptoService](./src/main/java/com/aegis/service/CryptoService.java):** Capa de servicio criptográfico que implementa la lógica de derivación PBKDF2, cifrado/descifrado simétrico AES-GCM-256, cálculo de hash SHA-256 y empaquetamiento binario.

---

## 2. Formato del Archivo Cifrado (`.enc`)

Para mantener la interoperabilidad y la independencia de bases de datos, los metadatos necesarios para el descifrado y verificación se empaquetan al inicio del flujo binario en un encabezado de longitud fija:

```
+-------------------+-----------------+---------------------------+-----------------------+
|  Salt (PBKDF2)    |    IV (GCM)     | SHA-256 Hash del Original |   Datos Cifrados      |
|    16 bytes       |    12 bytes     |         32 bytes          |  (Longitud Variable)  |
+-------------------+-----------------+---------------------------+-----------------------+
| <--   Offset 0    | <--  Offset 16  | <--       Offset 28       | <--     Offset 60     |
```

1.  **Salt (16 bytes):** Generado aleatoriamente con `SecureRandom` para evitar ataques de diccionario precalculados (Rainbow Tables).
2.  **IV / Nonce (12 bytes):** Vector de inicialización aleatorio de 12 bytes requerido por el modo AES-GCM para asegurar la unicidad de la clave.
3.  **Hash SHA-256 Original (32 bytes):** Hash criptográfico del archivo original antes del cifrado, utilizado para verificar la integridad absoluta del contenido tras el descifrado.
4.  **Datos Cifrados (Variable):** Datos cifrados con AES/GCM/NoPadding, que incluye la etiqueta de autenticación (Tag GCM de 16 bytes/128 bits) añadida al final por JCA.

---

## 3. Guía de Ejecución Local

### Prerrequisitos
*   **Java Development Kit (JDK):** Versión 17 o superior.
*   **Apache Maven:** Versión 3.8 o superior.

### Comandos de Ejecución
Siga estos pasos para inicializar el servidor:

1.  **Compilar y empaquetar el proyecto:**
    ```bash
    mvn clean package
    ```

2.  **Ejecutar la aplicación Spring Boot:**
    ```bash
    mvn spring-boot:run
    ```
3.  **Acceso desde el navegador:**
    [http://localhost:8085](http://localhost:8085)

---

## 4. Informe del Proyecto

### Metodología de Pruebas
La corrección y la seguridad del sistema se validaron mediante pruebas unitarias e integración automatizadas con JUnit 5 en [CryptoServiceTest.java](./src/test/java/com/aegis/CryptoServiceTest.java), simulando diferentes escenarios de uso y vectores de ataque comunes en el desarrollo web:
*   **Prueba de Ciclo Completo (Round-Trip):** Comprobación de que cualquier archivo plano sea cifrado, empaquetado, desempaquetado y descifrado correctamente, recuperando la información original sin ninguna alteración bit a bit.
*   **Simulación de Ataque por Fuerza Bruta / Diccionario (Contraseña Incorrecta):** Verificación de que el intento de descifrado con una contraseña errónea falle inmediatamente a nivel de cifrador autenticado (lanzando `CryptographicException` debido al fallo del tag de autenticación GCM) sin llegar a procesar o exponer los datos.
*   **Simulación de Ataque por Modificación de Criptograma (Bit-Flipping):** Alteración física deliberada de los bytes del texto cifrado para constatar que el modo AES/GCM detecta la falta de integridad a nivel criptográfico y detiene la ejecución.
*   **Simulación de Ataque por Alteración de Metadatos:** Modificación directa del hash SHA-256 original almacenado dentro de la cabecera empaquetada. Se valida que el sistema descifra el contenido pero detecta la alteración en el chequeo de integridad post-descifrado usando `MessageDigest.isEqual()`, abortando la descarga y lanzando una `IntegrityViolationException` explícita.

### Dificultades Técnicas Encontradas
*   **Manipulación de Flujos Binarios (Streams) frente a Respuestas HTTP:**
    Uno de los desafíos principales fue la composición dinámica del flujo de bytes empaquetado de forma contigua en memoria y su posterior envío directo a través de respuestas HTTP POST. Dado que los navegadores manejan las descargas de forma asíncrona tras un submit, no es posible devolver una respuesta de descarga (`Content-Disposition: attachment`) y al mismo tiempo redirigir la página del cliente o actualizar el DOM con un mensaje de éxito. Esto se solucionó mediante el uso de **Flash Attributes** en redirecciones HTTP controladas cuando ocurren excepciones criptográficas, permitiendo que la interfaz renderice dinámicamente banners de error sin exponer datos parciales.
*   **Cumplimiento de Estándares de Codificación Segura (SEI CERT Oracle):**
    Para cumplir con el estándar SEI CERT, no se pueden mantener secretos sensibles como strings inmutables en la pila del recolector de basura (Garbage Collector). Se diseñó la arquitectura para forzar la conversión inmediata de las contraseñas entrantes a arreglos de caracteres (`char[]`), los cuales se limpian de manera determinista llenándolos con caracteres nulos (`\0`) inmediatamente después de derivar la clave. Lo mismo se aplica a los búferes de bytes de clave simétrica generados en memoria.

### Conclusiones Académicas
1.  **Solidez del Algoritmo AES-256:**
    El algoritmo AES con una clave de 256 bits sigue siendo el estándar de facto para la confidencialidad de la información. Al emplearlo junto al modo GCM (Galois/Counter Mode), se consigue un esquema de Cifrado Autenticado (AEAD) que mitiga de forma nativa los ataques de manipulación de texto cifrado (como el ataque Bit-Flipping) y los ataques de oráculo de relleno (Padding Oracle Attacks) comunes en modos antiguos como CBC.
2.  **Necesidad Crítica de Derivación de Clave Robusta (PBKDF2):**
    El uso directo de contraseñas de usuario como claves de cifrado es una vulnerabilidad grave debido a su baja entropía. El estándar PBKDF2 (Password-Based Key Derivation Function 2) con HMAC-SHA256 y un factor de 100,000 iteraciones aplica un estiramiento de clave (Key Stretching) computacionalmente costoso, incrementando de manera drástica el esfuerzo requerido por un atacante para realizar búsquedas exhaustivas por fuerza bruta o ataques de diccionario offline.
3.  **Doble Barrera de Integridad en Aplicaciones Web:**
    Aunque el modo GCM provee verificación de integridad a nivel de criptograma (mediante el tag de autenticación), el cálculo de un hash SHA-256 del archivo original sin cifrar proporciona una segunda línea de defensa lógica a nivel de aplicación. Al realizar la comparación constante e independiente en memoria mediante métodos inmunes a ataques de tiempo (`MessageDigest.isEqual()`), el sistema garantiza que los archivos descifrados no sólo provienen de la misma clave de origen, sino que coinciden bit a bit exactamente con el archivo original cargado, blindando el flujo web contra colisiones o corrupciones lógicas del sistema.

package kz.vault.securefilevault;

import model.AuditLog;
import model.FileMetadata;
import model.SharedLink;
import model.User;
import org.junit.jupiter.api.Test;
import service.CryptoService;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.LocalDateTime;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class CryptoServiceTest {

    private final CryptoService cryptoService = new CryptoService();

    @Test
    void test01_GenerateSaltLength() {
        byte[] salt = cryptoService.generateSalt();
        assertNotNull(salt);
        assertEquals(16, salt.length);
    }

    @Test
    void test02_GenerateSaltUniqueness() {
        byte[] salt1 = cryptoService.generateSalt();
        byte[] salt2 = cryptoService.generateSalt();
        assertFalse(Arrays.equals(salt1, salt2));
    }

    @Test
    void test03_PBKDF2SamePasswordSameKey() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        SecretKey key1 = cryptoService.deriveKeyPBKDF2("StrongPass123", salt);
        SecretKey key2 = cryptoService.deriveKeyPBKDF2("StrongPass123", salt);
        assertArrayEquals(key1.getEncoded(), key2.getEncoded());
    }

    @Test
    void test04_PBKDF2DifferentPasswordDifferentKey() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        SecretKey key1 = cryptoService.deriveKeyPBKDF2("PasswordOne", salt);
        SecretKey key2 = cryptoService.deriveKeyPBKDF2("PasswordTwo", salt);
        assertFalse(Arrays.equals(key1.getEncoded(), key2.getEncoded()));
    }

    @Test
    void test05_PBKDF2KeySizeIs256Bits() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        SecretKey key = cryptoService.deriveKeyPBKDF2("MyPassword", salt);
        assertEquals(32, key.getEncoded().length);
    }

    @Test
    void test06_AESGCMEncryptDecryptText() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        SecretKey key = cryptoService.deriveKeyPBKDF2("SecretPassword", salt);
        String original = "Mini-Vault құпия құжат";

        byte[] encrypted = cryptoService.encryptAESGCM(original.getBytes(StandardCharsets.UTF_8), key);
        byte[] decrypted = cryptoService.decryptAESGCM(encrypted, key);

        assertEquals(original, new String(decrypted, StandardCharsets.UTF_8));
    }

    @Test
    void test07_AESGCMEncryptProducesDifferentCiphertextEachTime() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        SecretKey key = cryptoService.deriveKeyPBKDF2("SecretPassword", salt);
        byte[] data = "Same message".getBytes(StandardCharsets.UTF_8);

        byte[] enc1 = cryptoService.encryptAESGCM(data, key);
        byte[] enc2 = cryptoService.encryptAESGCM(data, key);

        assertFalse(Arrays.equals(enc1, enc2));
    }

    @Test
    void test08_AESGCMRejectsWrongPassword() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        SecretKey correctKey = cryptoService.deriveKeyPBKDF2("CorrectPass", salt);
        SecretKey wrongKey = cryptoService.deriveKeyPBKDF2("WrongPass", salt);

        byte[] encrypted = cryptoService.encryptAESGCM("Top Secret".getBytes(StandardCharsets.UTF_8), correctKey);

        assertThrows(AEADBadTagException.class, () -> cryptoService.decryptAESGCM(encrypted, wrongKey));
    }

    @Test
    void test09_AESGCMDetectsTamperedData() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        SecretKey key = cryptoService.deriveKeyPBKDF2("ValidPass", salt);
        byte[] encrypted = cryptoService.encryptAESGCM("Important Data".getBytes(StandardCharsets.UTF_8), key);

        encrypted[encrypted.length - 1] ^= 0x01;

        assertThrows(AEADBadTagException.class, () -> cryptoService.decryptAESGCM(encrypted, key));
    }

    @Test
    void test10_AESGCMEmptyData() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        SecretKey key = cryptoService.deriveKeyPBKDF2("Pass123", salt);
        byte[] encrypted = cryptoService.encryptAESGCM(new byte[0], key);
        byte[] decrypted = cryptoService.decryptAESGCM(encrypted, key);
        assertEquals(0, decrypted.length);
    }

    @Test
    void test11_SHA256HashLength() throws Exception {
        String hash = cryptoService.calculateSHA256("Hello".getBytes(StandardCharsets.UTF_8));
        assertEquals(64, hash.length());
    }

    @Test
    void test12_SHA256Deterministic() throws Exception {
        byte[] data = "Consistent Content".getBytes(StandardCharsets.UTF_8);
        assertEquals(cryptoService.calculateSHA256(data), cryptoService.calculateSHA256(data));
    }

    @Test
    void test13_SHA256DetectsSingleCharChange() throws Exception {
        String hash1 = cryptoService.calculateSHA256("File v1".getBytes(StandardCharsets.UTF_8));
        String hash2 = cryptoService.calculateSHA256("File v2".getBytes(StandardCharsets.UTF_8));
        assertNotEquals(hash1, hash2);
    }

    @Test
    void test14_RSAKeyPairGeneration() throws Exception {
        KeyPair pair = cryptoService.generateRSAKeyPair();
        assertNotNull(pair.getPublic());
        assertNotNull(pair.getPrivate());
    }

    @Test
    void test15_RSAEncryptDecryptAESKey() throws Exception {
        byte[] salt = cryptoService.generateSalt();
        SecretKey aesKey = cryptoService.deriveKeyPBKDF2("ShareKey", salt);
        KeyPair rsaPair = cryptoService.generateRSAKeyPair();

        String encryptedKey = cryptoService.encryptKeyWithRSA(aesKey, rsaPair.getPublic());
        SecretKey decryptedKey = cryptoService.decryptKeyWithRSA(encryptedKey, rsaPair.getPrivate());

        assertArrayEquals(aesKey.getEncoded(), decryptedKey.getEncoded());
    }

    @Test
    void test16_DigitalSignatureValid() throws Exception {
        KeyPair rsaPair = cryptoService.generateRSAKeyPair();
        byte[] document = "Signed Contract".getBytes(StandardCharsets.UTF_8);

        String signature = cryptoService.signData(document, rsaPair.getPrivate());
        assertTrue(cryptoService.verifySignature(document, signature, rsaPair.getPublic()));
    }

    @Test
    void test17_DigitalSignatureFailsOnModifiedDocument() throws Exception {
        KeyPair rsaPair = cryptoService.generateRSAKeyPair();
        byte[] document = "Original Contract".getBytes(StandardCharsets.UTF_8);
        byte[] fakeDocument = "Modified Contract".getBytes(StandardCharsets.UTF_8);

        String signature = cryptoService.signData(document, rsaPair.getPrivate());
        assertFalse(cryptoService.verifySignature(fakeDocument, signature, rsaPair.getPublic()));
    }

    @Test
    void test18_SharedLinkExpirationCheck() {
        SharedLink link = new SharedLink();
        link.setExpiresAt(LocalDateTime.now().minusMinutes(5));
        assertTrue(link.isExpired());

        link.setExpiresAt(LocalDateTime.now().plusHours(1));
        assertFalse(link.isExpired());
    }

    @Test
    void test19_FileMetadataDefaultVersion() {
        FileMetadata meta = new FileMetadata();
        assertEquals(1, meta.getVersion());
        assertNotNull(meta.getCreatedAt());
    }

    @Test
    void test20_AuditLogCreation() {
        User user = new User();
        user.setUsername("arslan");
        AuditLog log = new AuditLog("UPLOAD", "127.0.0.1", user);
        assertEquals("UPLOAD", log.getAction());
        assertEquals("arslan", log.getUser().getUsername());
    }
}

package dev.ysdaeth.keystore.core;

import dev.ysdaeth.keystore.securer.api.InvalidPasswordException;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

public class KeystoreLocalRepositoryTest {

    private static final AtomicInteger aliasNum = new AtomicInteger(0);

    private static final java.util.function.Supplier<String> keyAlias =
            () -> "alias-" + aliasNum.incrementAndGet();

    @TempDir
    Path tempDir;

    private Keystore createKeystore() {
        return Keystore.configure(tempDir.resolve("keystore")).build();
    }

    @Test
    void publicKey_withoutPassword_shouldBeRetrieved_withoutPassword() throws Exception {
        Keystore keystore = createKeystore();
        String alias = keyAlias.get();

        PublicKey publicKey = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPublic();
        keystore.save(publicKey, alias);

        Assertions.assertDoesNotThrow(() -> keystore.findKey(alias));

        Key actualKey = keystore.findKey(alias).orElse(null);
        Assertions.assertNotNull(actualKey, "Returned key was empty");
    }

    @Test
    void publicKey_withoutPassword_shouldBeRetrieved_withPassword() throws Exception {
        Keystore keystore = createKeystore();
        String alias = keyAlias.get();

        PublicKey publicKey = KeyPairGenerator.getInstance("RSA")
                .generateKeyPair().getPublic();

        keystore.save(publicKey, alias);

        char[] notRequiredPassword = "uselessPassword".toCharArray();

        Assertions.assertDoesNotThrow(
                () -> keystore.findKey(alias, notRequiredPassword)
        );

        Key actualKey = keystore.findKey(alias, notRequiredPassword).orElse(null);
        Assertions.assertNotNull(actualKey, "Returned key was empty");
    }

    @Test
    void publicKey_withPassword_shouldThrow_withoutPassword() throws Exception {
        Keystore keystore = createKeystore();
        String alias = keyAlias.get();

        char[] password = "password".toCharArray();
        PublicKey publicKey = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPublic();

        keystore.save(publicKey, alias, password);

        Assertions.assertThrows(
                InvalidPasswordException.class,
                () -> keystore.findKey(alias)
        );
    }

    @Test
    void publicKey_withPassword_shouldBeRetrieved_withPassword() throws Exception {
        Keystore keystore = createKeystore();
        String alias = keyAlias.get();

        char[] password = "password".toCharArray();
        PublicKey publicKey = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPublic();

        keystore.save(publicKey, alias, password);

        Assertions.assertDoesNotThrow(() -> keystore.findKey(alias, password));

        Optional<Key> key = keystore.findKey(alias, password);
        Assertions.assertTrue(key.isPresent());
    }

    @Test
    void secretKey_shouldBeSaved_andRetrieved() throws Exception {
        Keystore keystore = createKeystore();

        SecretKey privateKey = KeyGenerator.getInstance("AES").generateKey();
        String alias = keyAlias.get();
        char[] password = "password".toCharArray();

        keystore.save(privateKey, alias, password);

        Key key = keystore.findKey(alias, password).orElse(null);
        Assertions.assertNotNull(key, "Saved secret key was empty.");
    }

    @Test
    void privateKey_shouldBeSaved_andRetrieved() throws Exception {
        Keystore keystore = createKeystore();

        PrivateKey privateKey = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPrivate();
        String alias = keyAlias.get();
        char[] password = "password".toCharArray();

        keystore.save(privateKey, alias, password);

        Key key = keystore.findKey(alias, password).orElse(null);
        Assertions.assertNotNull(key, "Saved private key was empty.");
    }


    @Test
    void privateKey_shouldBeSaved_andThrow_onIncorrectPassword() throws Exception {
        Keystore keystore = createKeystore();

        PrivateKey privateKey = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPrivate();
        String alias = keyAlias.get();
        char[] password = "password".toCharArray();

        keystore.save(privateKey, alias, password);

        Assertions.assertThrowsExactly(InvalidPasswordException.class,()->{
         keystore.findKey(alias, "incorrect password".toCharArray());
        });
    }

}

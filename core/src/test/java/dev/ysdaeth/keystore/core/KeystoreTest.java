package dev.ysdaeth.keystore.core;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Optional;
import java.util.stream.Stream;

public class KeystoreTest {

    StubEntryRepository repository = new StubEntryRepository();
    Keystore keystore = Keystore.configure(repository).build();
    final char[] password = "password".toCharArray();


    @AfterEach
    void clear(){
        repository.clear();
    }

    @Test
    void save_shouldSaveKey() throws Exception {

        Key key = KeyGenerator.getInstance("AES").generateKey();

        String alias = "alias-test_x";
        assertDoesNotThrow( () -> {
            keystore.save(key, alias, password);
        });

        boolean exists = repository.contains(alias);
        assertTrue(exists, "Key does not exists");
    }

    @Test
    void remove_shouldRemoveKey() throws Exception {
        String alias = "alias-test_1";
        Key key = KeyGenerator.getInstance("AES").generateKey();
        char[] password = "password".toCharArray();
        keystore.save(key, alias, password);
        keystore.delete(alias);

        boolean contains = repository.contains(alias);
        assertFalse(contains, "Key was not removed from repository");
    }

    @ParameterizedTest
    @MethodSource("generateAllTypeKeys")
    void find_shouldReturnTheSameType(Key key, String alias) {

        String expectedKeyAlgorithm = key.getAlgorithm();
        byte[] expectedBytes = key.getEncoded().clone();

        assertDoesNotThrow( () -> {
            keystore.save(key, alias, password);
        });

        Key actualKey = keystore.findKey(alias, password).orElse(null);

        assertNotNull(actualKey,"returned key is null for alias:  " + alias);
        assertEquals(expectedKeyAlgorithm, actualKey.getAlgorithm());
        assertArrayEquals(expectedBytes, actualKey.getEncoded());
        assertInstanceOf(key.getClass(), actualKey);
    }

    @Test
    void save_shouldSaveCustomKeyType(){
        String alias = "save_shouldSaveCustomKeyType";
        CustomKeyType customKeyType = new CustomKeyType();

        assertDoesNotThrow(()->{
            keystore.save(customKeyType, alias, password);
        });

        boolean contains = repository.contains(alias);
        assertTrue(contains,"Custom key is not present in the repository");
    }

    @Test
    void find_shouldReturnCustomKeyType(){
        String alias = "custom-key-alias";
        CustomKeyType customKeyType = new CustomKeyType();

        assertDoesNotThrow(()->{
            keystore.save(customKeyType, alias, password);
            keystore.findKey(alias, password);
        });

        Key key = keystore.findKey(alias, password).orElse(null);
        assertNotNull(key,"Returned custom key type was null");

        boolean contains = repository.contains(alias);
        assertTrue(contains,"Custom key is not present in the repository");
    }



    static Stream<Arguments> generateAllTypeKeys() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        SecretKey secretKey = KeyGenerator.getInstance("AES").generateKey();

        return Stream.of(
                Arguments.of(keyPair.getPrivate(), "private-alias"),
                Arguments.of(keyPair.getPublic(),"public-alias"),
                Arguments.arguments(secretKey, "secret-alias")
        );
    }

    private static final class CustomKeyType implements SecretKey {

        @Override
        public String getAlgorithm() {
            return "CustomKeyType";
        }

        @Override
        public String getFormat() {
            return "CustomKeyType";
        }

        @Override
        public byte[] getEncoded() {
            return new byte[]{1,2,3,4,5,6,7};
        }
    }

}

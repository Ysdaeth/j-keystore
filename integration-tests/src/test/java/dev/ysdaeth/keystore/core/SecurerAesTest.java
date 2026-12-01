package dev.ysdaeth.keystore.core;

import dev.ysdaeth.keystore.core.api.EntryType;
import dev.ysdaeth.keystore.core.api.KeystoreEntry;
import dev.ysdaeth.keystore.core.api.UnencryptedEntry;
import dev.ysdaeth.keystore.deriver.api.KeyDeriverFactory;
import dev.ysdaeth.keystore.securer.aes.EntrySecurerAES_GCM;
import dev.ysdaeth.keystore.securer.api.EntrySecurer;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Arrays;
import java.util.stream.Stream;

/**
 * temporary test, to be moved to the entry-securer-aes module
 */
public class SecurerAesTest {

    private final char[] PASSWORD = "password".toCharArray();

    private final KeyDeriverFactory factory = new DefaultKeyDeriverFactory();
    private EntrySecurerAES_GCM securerAESGcm = new EntrySecurerAES_GCM(factory);

    @ParameterizedTest
    @MethodSource("entrySecurers")
    void getName_shouldReturnNonNullName(EntrySecurer securer){
        String name = securer.getName();
        Assertions.assertNotNull(name);
    }

    @ParameterizedTest
    @MethodSource("entrySecurers")
    void encrypt_shouldNotReturnRawBytes(EntrySecurer securer)
            throws Exception {

        byte[] secret = new byte[]{1,2,3,4,5,6,7,8};

        UnencryptedEntry unsecureEntry = new UnencryptedEntry(
                secret.clone(), "algorithm", EntryType.SECRET_KEY
        );

        KeystoreEntry securedEntry = securer.encrypt(unsecureEntry, PASSWORD);
        byte[] encrypted = securedEntry.getKey();

        boolean arrayEquals = Arrays.equals(secret, encrypted);
        Assertions.assertFalse(arrayEquals,"Secret is not encrypted");
    }

    @ParameterizedTest
    @MethodSource("entrySecurers")
    void encrypt_shouldBeReversible(EntrySecurer securer)
            throws Exception {

        byte[] secret = new byte[]{1,2,3,4,5,6,7,8};

        UnencryptedEntry unsecureEntry = new UnencryptedEntry(
                secret.clone(),
                "algorithm",EntryType.SECRET_KEY
        );

        KeystoreEntry securedEntry = securer.encrypt(unsecureEntry, PASSWORD);
        UnencryptedEntry decrypted = securer.decrypt(securedEntry, PASSWORD);

        Assertions.assertArrayEquals(secret.clone(), decrypted.getKey());

    }

    static Stream<EntrySecurer> entrySecurers(){
        KeyDeriverFactory keyDeriverFactory = new DefaultKeyDeriverFactory();
        return Stream.of(
                new EntrySecurerAES_GCM(keyDeriverFactory)
        );
    }


}

package dev.ysdaeth.keystore.core;

import dev.ysdaeth.keystore.core.api.EntryType;
import dev.ysdaeth.keystore.core.api.UnencryptedEntry;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.crypto.SecretKey;
import java.security.*;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;


public class KeyRevitalizerSecurityProvidersTest {

    static List<KeyPair> allPairs = TestUtils.allPossibleKeyPairs();
    static List<SecretKey> allSymmetricKeys = TestUtils.getAllPossibleKeys();

    @ParameterizedTest
    @MethodSource("keyStream")
    void recoverKey_shouldReturnExpected(Key key, EntryType entryType){
        final byte[] expectedBytes = key.getEncoded();
        final String expectedKeyAlg = key.getAlgorithm();
        final EntryType expectedType = entryType;

        UnencryptedEntry entry = new UnencryptedEntry(expectedBytes, expectedKeyAlg, expectedType);

        Key actualKey = KeyRevitalizer.recoverKey(entry);

        Assertions.assertNotNull(actualKey,"Actual key is null");
        Assertions.assertEquals(expectedKeyAlg, actualKey.getAlgorithm());
        Assertions.assertArrayEquals(expectedBytes, actualKey.getEncoded());
    }


    static Stream<Arguments> keyStream(){

        List<Arguments> argsList = new ArrayList<>(allSymmetricKeys.size() + allPairs.size() * 2);

        for(SecretKey key: allSymmetricKeys){
            Arguments arg =  Arguments.of(key,EntryType.SECRET_KEY);
            argsList.add(arg);
        }

        for(KeyPair pair: allPairs){
            PrivateKey privateKey = pair.getPrivate();
            PublicKey publicKey = pair.getPublic();

            argsList.add(
                    Arguments.of(
                            publicKey, EntryType.PUBLIC_KEY
                    ));

            argsList.add(
                    Arguments.of(
                            privateKey, EntryType.PRIVATE_KEY
            ));
        }
        return argsList.stream();
    }


}

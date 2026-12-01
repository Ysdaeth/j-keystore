package dev.ysdaeth.keystore.repository.local;

import dev.ysdaeth.keystore.core.api.EntryType;
import dev.ysdaeth.keystore.core.api.KeystoreEntry;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.Map;

public class Serializer_VOLSE_Test {

    char lineSeparator = EntryAtomicSerializer_VOLSE.LINE_SEPARATOR;
    char paramPairsSeparator = EntryAtomicSerializer_VOLSE.MAP_ENTRY_SEPARATOR;
    char paramKeyValueSeparator = EntryAtomicSerializer_VOLSE.MAP_KEY_VALUE_SEPARATOR;

    EntryAtomicSerializer_VOLSE serializer = new EntryAtomicSerializer_VOLSE();

    @Test
    void serialize_shouldReturn_expectedString() {
        Map<String,String> kdfParams = Map.of("param1","value1");
        KeystoreEntry entry = KeystoreEntry.secured(
                EntryType.SECRET_KEY,
                "key-alg",
                new byte[]{1,2,3},
                "securer-name",
                "kdf-name",
                kdfParams
        );

        String actualSerialized = serializer.serialize(entry);
        String expectedSerialized =
                "SECRET_KEY" + lineSeparator +
                        "key-alg" + lineSeparator +
                        "AQID" + lineSeparator +
                        "securer-name" + lineSeparator +
                        "kdf-name" + lineSeparator +
                        "param1" + paramKeyValueSeparator + "value1";

        Assertions.assertEquals(expectedSerialized, actualSerialized);
    }

    @Test
    void serialize_shouldBeReversible(){
        String serialized =
                "SECRET_KEY" + lineSeparator +
                        "key-alg" + lineSeparator +
                        "AQID" + lineSeparator +
                        "securer-name" + lineSeparator +
                        "kdf-name" + lineSeparator +
                        "param1" + paramKeyValueSeparator + "value1" + paramPairsSeparator +
                        "param2" + paramKeyValueSeparator + "value2";


        KeystoreEntry deserialized = serializer.deserialize(serialized);

        Assertions.assertEquals(EntryType.SECRET_KEY, deserialized.getEntryType());
        Assertions.assertEquals("key-alg", deserialized.getKeyAlg());
        Assertions.assertArrayEquals(Base64.getDecoder().decode("AQID"), deserialized.getKey());
        Assertions.assertEquals("kdf-name", deserialized.getKdf());

        Map<String, String> params = deserialized.getKdfParams();
        Assertions.assertNotNull(params);

        Assertions.assertNotNull(params.get("param1"));
        Assertions.assertEquals( "value1", params.get("param1"));

        Assertions.assertNotNull(params.get("param2"));
        Assertions.assertEquals( "value2", params.get("param2"));
    }
}

package dev.ysdaeth.keystore.repository.local;

import dev.ysdaeth.keystore.core.api.EntryType;
import dev.ysdaeth.keystore.core.api.KeystoreEntry;

import java.util.*;

/**
 * VLOSE - VISIBLE LINE ORDERED SECURED ENTRY
 */
class EntryAtomicSerializer_VOLSE {

    // PACKAGE PRIVATE FOR TESTS ONLY, DO NOT USE BEYOND TESTS - START
    static final char MAP_KEY_VALUE_SEPARATOR = '\u001F';
    static final char MAP_ENTRY_SEPARATOR = '\u001D';
    static final char LINE_SEPARATOR = '\n';
    // PACKAGE PRIVATE FOR TESTS ONLY, DO NOT USE BEYOND TESTS - END

    String serialize(KeystoreEntry keystoreEntry) throws IllegalArgumentException {
        StringBuilder builder = new StringBuilder();

        String entryType = keystoreEntry.getEntryType().name();
        builder.append(entryType).append(LINE_SEPARATOR);

        String keyAlg = keystoreEntry.getKeyAlg();
        builder.append(keyAlg).append(LINE_SEPARATOR);

        String mainKey = toBase64(keystoreEntry.getKey());
        builder.append(mainKey).append(LINE_SEPARATOR);

        String securer = keystoreEntry.getSecurer();
        builder.append(securer).append(LINE_SEPARATOR);

        String kdf = keystoreEntry.getKdf();
        builder.append(kdf).append(LINE_SEPARATOR);

        String params = serializeMap(keystoreEntry.getKdfParams());
        builder.append(params);

        return builder.toString();
    }


    private static String serializeMap(Map<String, String> map) {
        nullCheck(map,"Map must not be null");
        String delimiter = "" + MAP_ENTRY_SEPARATOR;
        StringJoiner joiner = new StringJoiner(delimiter);

        for (var entry : map.entrySet()) {
            joiner.add(entry.getKey() + MAP_KEY_VALUE_SEPARATOR + entry.getValue());
        }

        return joiner.toString();
    }


    KeystoreEntry deserialize(String serializedEntry) throws IllegalArgumentException {
        String delimiter = "" + LINE_SEPARATOR;

        String[] lines = Arrays.stream(serializedEntry.split(delimiter))
                .filter(s->!s.isBlank()).toArray(String[]::new);

        try{
            return KeystoreEntry.secured(
                    EntryType.valueOf(lines[0]), // key type
                    lines[1], // key algorithm
                    fromBase64(lines[2]), // key
                    lines[3], // securer
                    lines[4], // kdf
                    deserializeParametersMap(lines[5]) // kdf params
            );
        }catch (Exception e){
            throw new IllegalArgumentException("Failed to deserialize entry. " + e.getMessage(), e);
        }
    }

    private static Map<String,String> deserializeParametersMap(String serializedMap) {
        String[] entries = serializedMap.split("" + MAP_ENTRY_SEPARATOR);
        Map<String,String> resultMap = new HashMap<>(entries.length);

        String keyValueDelimiter = "" + MAP_KEY_VALUE_SEPARATOR;
        for(String entry: entries) {
            if(entry.isBlank()) continue;
            String[] paramEntryParts = entry.split(keyValueDelimiter);
            if(paramEntryParts.length != 2) continue;
            String paramName = paramEntryParts[0];
            String value = paramEntryParts[1];
            resultMap.put(paramName , value);
        }

        return resultMap;
    }
    private static String toBase64(byte[] bytes){
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static byte[] fromBase64(String base64){
        return Base64.getDecoder().decode(base64);
    }

    private static <T> T nullCheck(T obj, String exMsg){
        if(obj == null) throw new IllegalArgumentException(exMsg);
        return obj;
    }
}

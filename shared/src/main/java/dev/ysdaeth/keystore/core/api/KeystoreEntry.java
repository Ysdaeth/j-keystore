package dev.ysdaeth.keystore.core.api;

import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;

public class KeystoreEntry {

    private final String keyAlg;
    private final EntryType entryType;
    private final byte[] key;
    private final String securer;
    private final String kdf;
    private final Map<String,String> kdfParams;

    private KeystoreEntry(
            EntryType entryType,
            String keyAlg,
            byte[] key,
            String securer,
            String kdf,
            Map<String, String> kdfParams) {

        this.entryType = entryType;
        this.keyAlg = keyAlg;
        this.key = key.clone();
        this.securer = securer;
        this.kdf = kdf;
        this.kdfParams = kdfParams == null
                ? null
                : new HashMap<>(kdfParams);
    }

    public static KeystoreEntry secured(
            EntryType entryType,
            String keyAlg,
            byte[] key,
            String securer,
            String kdf,
            Map<String, String> kdfParams) throws IllegalArgumentException {

        return new KeystoreEntry(
                checkIfNull(entryType,"Entry type must not be null"),
                checkIfNull(keyAlg,"Key algorithm must not be null"),
                checkIfNull(key,"Key must not be null"),
                checkIfNull(securer,"Securer name must not be null"),
                checkIfNull(kdf,"KDF name must not be null"),
                checkIfNull(kdfParams,"KDF params must not be null"));
    }

    public static KeystoreEntry unsecured(PublicKey publicKey){
        return unsecured(
                EntryType.PUBLIC_KEY,
                publicKey.getAlgorithm(),
                publicKey.getEncoded()
        );
    }

    public static KeystoreEntry unsecured(EntryType type,String keyAlg, byte[] key){
        return new KeystoreEntry(
                checkIfNull(type,"Entry type must not be null"),
                checkIfNull(keyAlg,"Key algorithm must not be null"),
                checkIfNull(key,"key bytes must not be null"),
                null,null,null
        );
    }

    private static  <T> T checkIfNull(T obj, String msg) throws IllegalArgumentException {
        if(obj == null) throw new IllegalArgumentException(msg);
        return obj;
    }

    public String getKeyAlg() {
        return keyAlg;
    }

    public EntryType getEntryType() {
        return entryType;
    }

    public byte[] getKey() {
        return key.clone();
    }

    public String getSecurer() {
        return securer;
    }

    public String getKdf() {
        return kdf;
    }

    public Map<String, String> getKdfParams() {
        return kdfParams == null ? null : new HashMap<>(kdfParams);
    }
}

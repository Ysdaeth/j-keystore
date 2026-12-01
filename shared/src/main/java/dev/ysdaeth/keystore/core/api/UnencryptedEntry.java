package dev.ysdaeth.keystore.core.api;

import javax.crypto.SecretKey;
import java.security.PrivateKey;
import java.security.PublicKey;

public class UnencryptedEntry {
    private final String keyAlgorithm;
    private final EntryType entryType;
    private final byte[] key;
    public boolean destroyed = false;

    public UnencryptedEntry(SecretKey key) {
        nullCheck(key,"Key must not be null");
        this(
                key.getEncoded(),
                key.getAlgorithm(),
                EntryType.SECRET_KEY
        );
    }

    public UnencryptedEntry(PrivateKey privateKey){
        nullCheck(privateKey,"Private key must not be null");
        this(
                privateKey.getEncoded(),
                privateKey.getAlgorithm(),
                EntryType.PRIVATE_KEY
        );
    }

    public UnencryptedEntry(PublicKey publicKey){
        nullCheck(publicKey, "Public key must not be null");
        this(
                publicKey.getEncoded(),
                publicKey.getAlgorithm(),
                EntryType.PUBLIC_KEY
        );
    }

    public UnencryptedEntry(
            byte[] key,
            String keyAlgorithm,
            EntryType entryType
    ) {
        this.key = nullCheck(key,"Key bytes should not be null").clone();
        this.keyAlgorithm = nullCheck(keyAlgorithm,"Key algorithm should not be null");
        this.entryType = nullCheck(entryType, "Entry type should not be null");
    }

    public byte[] getKey(){
        return key.clone();
    }

    public String algorithm(){
        return keyAlgorithm;
    }

    public EntryType getEntryType() {
        return entryType;
    }

    private static <T> T nullCheck(T obj, String msg) throws IllegalArgumentException {
        if(obj == null) throw new IllegalArgumentException(msg);
        return obj;
    }
}

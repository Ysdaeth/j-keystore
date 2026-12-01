package dev.ysdaeth.keystore.core.api;

import java.security.PublicKey;
import java.util.Objects;

public class PublicEntry {
    private final String keyAlg;
    private final byte[] publicKey;

    public PublicEntry(PublicKey publicKey) {
        this.keyAlg = publicKey.getAlgorithm();
        this.publicKey = publicKey.getEncoded();
    }

    public PublicEntry(byte[] publicKey, String keyAlgorithm) {
        this.keyAlg = Objects.requireNonNull(keyAlgorithm);
        this.publicKey = Objects.requireNonNull(publicKey).clone();
    }

    public String getKeyAlgorithm() {
        return keyAlg;
    }

    public byte[] getPublicKey() {
        return publicKey.clone();
    }
}

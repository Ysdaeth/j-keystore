package dev.ysdaeth.keystore.repository.local;


import dev.ysdaeth.keystore.core.api.KeystoreEntry;

public interface AtomicEntrySerializer {

    String serialize(KeystoreEntry keystoreEntry);
    KeystoreEntry deserialize(String serializedEntry) throws IllegalArgumentException;
}

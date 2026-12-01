package dev.ysdaeth.keystore.securer.api;

import dev.ysdaeth.keystore.core.api.KeystoreEntry;
import dev.ysdaeth.keystore.core.api.UnencryptedEntry;
import dev.ysdaeth.keystore.deriver.api.KeyDeriverFactory;

import java.util.List;

public class StubEntrySecurer extends EntrySecurer {

    final String name;

    public StubEntrySecurer(String name, List<KeyDeriverFactory> factories) {
        super(factories);
        this.name = name;
    }

    @Override
    public KeystoreEntry encrypt(UnencryptedEntry unsecureEntry, char[] password) {
        return null;
    }

    @Override
    public UnencryptedEntry decrypt(KeystoreEntry securedEntry, char[] password){
        return null;
    }

    @Override
    public String getName() {return name;}
}

package dev.ysdaeth.keystore.core;

import dev.ysdaeth.keystore.core.api.KeystoreEntry;
import dev.ysdaeth.keystore.repository.api.EntryAccessException;
import dev.ysdaeth.keystore.repository.api.EntryAlreadyExistsException;
import dev.ysdaeth.keystore.repository.api.EntryRepository;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

class StubEntryRepository implements EntryRepository {

    private final Map<String,KeystoreEntry> entryMap = new HashMap<>();


    @Override
    public void saveKeystoreEntry(String alias, KeystoreEntry keystoreEntry)
            throws EntryAlreadyExistsException, EntryAccessException {

        boolean exists = entryMap.containsKey(alias);
        if(exists) throw new EntryAlreadyExistsException("entry exists");
        entryMap.put(alias, keystoreEntry);
    }

    @Override
    public Optional<KeystoreEntry> findKeystoreEntry(String alias) throws EntryAccessException {
        return Optional.ofNullable(
                entryMap.get(alias)
        );
    }

    @Override
    public boolean delete(String alias) throws EntryAccessException {
        var removed = entryMap.remove(alias);
        return removed != null;
    }

    void clear(){
        entryMap.clear();
    }

    boolean contains(String alias){
        return entryMap.get(alias) != null;
    }
}

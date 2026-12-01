package dev.ysdaeth.keystore.repository.api;


import dev.ysdaeth.keystore.core.api.KeystoreEntry;

import java.util.Optional;

public interface EntryRepository {

    /**
     * Saves key entry under specified alias, if alias is already present, it throws exception.
     * @param alias alias of the secured entry
     * @param keystoreEntry entry to be saved
     * @throws EntryAlreadyExistsException when alias already exists and is not instance of the KeyPair.
     * @throws EntryAccessException when you have no permission to access the resource, IOException happens, etc.
     */
    void saveKeystoreEntry(String alias, KeystoreEntry keystoreEntry)
            throws EntryAlreadyExistsException, EntryAccessException;

    /**
     * Finds key entry under specified alias
     * @param alias alias of the secured entry
     * @throws EntryAlreadyExistsException when alias already exists.
     * @throws EntryAccessException when you have no permission to access the resource, IOException happens, etc.
     */
    Optional<KeystoreEntry> findKeystoreEntry(String alias) throws EntryAccessException;

    /**
     * Deletes key entry under specified alias.
     * @param alias alias of the secured entry
     * @throws EntryAlreadyExistsException when alias already exists.
     * @throws EntryAccessException when you have no permission to access the resource, IOException happens, etc.
     */
    boolean delete(String alias) throws EntryAccessException;
}

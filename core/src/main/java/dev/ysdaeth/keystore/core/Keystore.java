package dev.ysdaeth.keystore.core;

import dev.ysdaeth.keystore.core.api.KeystoreEntry;
import dev.ysdaeth.keystore.core.api.UnencryptedEntry;
import dev.ysdaeth.keystore.core.exception.EntryRecoveryException;
import dev.ysdaeth.keystore.core.exception.SecurerNotFoundException;
import dev.ysdaeth.keystore.repository.api.EntryAccessException;
import dev.ysdaeth.keystore.repository.api.EntryAlreadyExistsException;
import dev.ysdaeth.keystore.repository.api.EntryRepository;
import dev.ysdaeth.keystore.securer.api.*;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.file.Path;
import java.security.*;
import java.util.List;
import java.util.Optional;

public class Keystore {

    private final EntryRepository entryRepository;
    private final List<EntrySecurerFactory> entrySecurerFactories;

    /**
     * Init keystore with
     * @param entryRepository repository
     * @param factories list of factories with registered entry securers
     */
    Keystore(EntryRepository entryRepository, List<EntrySecurerFactory> factories)
            throws IORuntimeException {

        this.entryRepository = entryRepository;
        this.entrySecurerFactories = factories;
    }

    /**
     * configurer keystore with local repository {@link dev.ysdaeth.keystore.repository.local.EntryRepositoryLocal}
     * @param keystorePath filesystem path where to save secured entries
     * @return configured instance builder
     * @throws IORuntimeException when failed to create directory
     */
    public static KeystoreBuilder configure(Path keystorePath) throws IORuntimeException {
        try {
            return new KeystoreBuilder(keystorePath);
        } catch (IOException e){
            throw new IORuntimeException(e.getMessage(), e);
        }
    }
    /**
     * configure keystore with custom repository where secured entries will be saved.
     * @param entryRepository repository with secured entries
     * @return configured instance builder
     */
    public static KeystoreBuilder configure(EntryRepository entryRepository) {
        return new KeystoreBuilder(entryRepository);
    }

    /**
     * Save public key. Key is not encrypted.
     * @param publicKey key to be encrypted and saved
     * @param alias alias for the key
     * @throws EntryAlreadyExistsException when any key with specified alias already exists
     * @throws EntryAccessException when entry cannot be saved for some reason
     */
    public void save(PublicKey publicKey, String alias)
            throws EntryAlreadyExistsException, EntryAccessException {

        KeystoreEntry entry = KeystoreEntry.unsecured(publicKey);
        entryRepository.saveKeystoreEntry(alias, entry);
    }

    /**
     * Saves public key. Key is encrypted with a password.
     * @param publicKey public key to be encrypted and saved
     * @param alias alias for the key
     * @param password password for key derivation and saving
     * @throws EntryAlreadyExistsException when any key with specified alias already exists
     * @throws EntryAccessException when entry cannot be saved for some reason
     */
    public void save(PublicKey publicKey, String alias, char[] password)
            throws EntryAlreadyExistsException, EntryAccessException {

        UnencryptedEntry unencryptedEntry = new UnencryptedEntry(publicKey);
        encryptAndSave(alias, unencryptedEntry, password);

    }

    /**
     * Saves key. Key is encrypted with a password.
     * @param privateKey key to be encrypted and saved
     * @param alias alias for the key
     * @param password password for key derivation and saving
     * @throws EntryAlreadyExistsException when any key with specified alias already exists
     * @throws EntryAccessException when entry cannot be saved for some reason
     */
    public void save(PrivateKey privateKey, String alias, char[] password)
            throws IORuntimeException, EntryAlreadyExistsException {

        UnencryptedEntry unencryptedEntry = new UnencryptedEntry(privateKey);
        encryptAndSave(alias, unencryptedEntry, password);

    }

    /**
     * Saves key. Key is encrypted with a password.
     * @param secretKey key to be encrypted and saved
     * @param alias alias for the key
     * @param password password for key derivation and saving
     * @throws EntryAlreadyExistsException when any key with specified alias already exists
     * @throws EntryAccessException when entry cannot be saved for some reason
     */
    public void save(SecretKey secretKey, String alias, char[] password)
            throws IORuntimeException, EntryAlreadyExistsException {

        UnencryptedEntry unencryptedEntry = new UnencryptedEntry(secretKey);
        encryptAndSave(alias, unencryptedEntry, password);
    }

    /**
     * Saves key. Key is encrypted with a password.
     * @param key key to be encrypted and saved
     * @param alias alias for the key
     * @param password password for key derivation and saving
     * @throws EntryAlreadyExistsException when any key with specified alias already exists
     * @throws EntryAccessException when entry cannot be saved for some reason
     */
    public void save(Key key, String alias, char[] password)
            throws IORuntimeException, EntryAlreadyExistsException {

        switch (key) {
            case SecretKey ssk -> save(ssk, alias, password);
            case PublicKey spb -> save(spb, alias, password);
            case PrivateKey spv -> save(spv, alias, password);
            case null -> throw new IllegalArgumentException("Key must not be null");
            default -> throw new IllegalArgumentException("Unsupported Key instance");
        }
    }

    private void encryptAndSave(String alias, UnencryptedEntry entry, char[] password)
            throws EntryAlreadyExistsException {

        EntrySecurer securer = entrySecurerFactories.getFirst().findDefault();
        try{
            KeystoreEntry secured = securer.encrypt(entry, password);
            entryRepository.saveKeystoreEntry(alias, secured);
        }catch (GeneralSecurityException e){
            throw new RuntimeException("Failed to encrypt entry." + e.getMessage(), e);
        }
    }

    /**
     * It returns the encrypted key.
     * If key exists, but was not secured with a password, like public key, then password is skipped.
     * @param alias alias of the key to be found
     * @param password password
     * @return key saved with that alias
     * @throws SecurerNotFoundException when there is no registered securer, but entry used that securer.
     * @throws EntryRecoveryException when entry exists, but couldn't be recovered for some reason
     * @throws InvalidPasswordException when entry was secured with a password, but password does not match
     */
    public Optional<Key> findKey(String alias, char[] password)
            throws SecurerNotFoundException, EntryRecoveryException, InvalidPasswordException {

        UnencryptedEntry unencryptedEntry = findAndDecrypt(alias, password);
        if(unencryptedEntry == null) return Optional.empty();

        Key key = KeyRevitalizer.recoverKey(unencryptedEntry);
        return Optional.of(key);
    }

    /**
     * Finds and returns public key if was not secured with a password,
     * if public key entry exists, but was secured with a password then exception is thrown.
     * @param alias alias of the key to be found
     * @return key
     * @throws EntryRecoveryException when entry exists, but couldn't be recovered for some reason
     * @throws InvalidPasswordException when entry was secured with a password
     */
    public Optional<PublicKey> findKey(String alias)
            throws EntryRecoveryException, InvalidPasswordException {

        UnencryptedEntry unencryptedEntry = findAndDecrypt(alias, null);
        if(unencryptedEntry == null) return Optional.empty();

        PublicKey publicKey = KeyRevitalizer.regeneratePublic(unencryptedEntry);
        return Optional.of(publicKey);
    }

    private UnencryptedEntry findAndDecrypt(String alias, char[] password)
            throws EntryAccessException, SecurerNotFoundException, InvalidPasswordException {

        KeystoreEntry keystoreEntry = entryRepository.findKeystoreEntry(alias).orElse(null);
        if(keystoreEntry == null) return null;
        String securerName = keystoreEntry.getSecurer();

        // if not encrypted, then return.
        if(securerName == null){
            return new UnencryptedEntry(
                    keystoreEntry.getKey(),
                    keystoreEntry.getKeyAlg(),
                    keystoreEntry.getEntryType()
            );
        }
        if(password == null) throw new InvalidPasswordException("Entry is secured, but password was not provided");

        // else find securer and decrypt
        EntrySecurer securer = findSecurer(securerName);
        try {
            return securer.decrypt(keystoreEntry, password);
        } catch(GeneralSecurityException e){
            throw new EntryAccessException("Failed to decrypt Keystore entry '%s' "
                    .formatted(alias) + e.getMessage(), e);
        }
    }

    private EntrySecurer findSecurer(String securerName) throws SecurerNotFoundException {
        for(EntrySecurerFactory factory: entrySecurerFactories){
            EntrySecurer securer = factory.findSecurer(securerName);
            if(securer != null) return securer;
        }

        throw new SecurerNotFoundException("Securer '%s' was not found."
                .formatted(securerName));
    }

    public boolean delete(String alias) {
        return entryRepository.delete(alias);
    }

}

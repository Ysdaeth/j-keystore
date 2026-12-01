package dev.ysdaeth.keystore.repository.local;

import dev.ysdaeth.keystore.core.api.EntryType;
import dev.ysdaeth.keystore.core.api.KeystoreEntry;
import dev.ysdaeth.keystore.repository.api.EntryAccessException;
import dev.ysdaeth.keystore.repository.api.EntryAlreadyExistsException;
import dev.ysdaeth.keystore.repository.api.EntryRepository;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Optional;

public class EntryRepositoryLocal implements EntryRepository {

    private final Path keystorePath;

    private static final String METADATA_DIR_NAME = ".ks-metadata";

    private final EntryRepositoryMetadata metadataRepository;
    private final EntrySerializerANS1_DER serializerDer = new EntrySerializerANS1_DER();
    private final EntryAtomicSerializer_VOLSE serializerVOLSE1 = new EntryAtomicSerializer_VOLSE();

    public EntryRepositoryLocal(Path keystorePath) throws IOException {

        Files.createDirectories(keystorePath);
        this.keystorePath = keystorePath;
        Path metadataPath = Path.of(keystorePath.toString(), METADATA_DIR_NAME) ;
        this.metadataRepository = new EntryRepositoryMetadata(metadataPath);
    }

    @Override
    public void saveKeystoreEntry(String alias, KeystoreEntry keystoreEntry)
            throws EntryAlreadyExistsException, EntryAccessException {

        boolean exists =  findAnyExistingPath(alias, FileFormat.pem, FileFormat.volse) != null;
        if(exists){
            throw new EntryAlreadyExistsException("'%s' already exists".formatted(alias));
        }

        FileFormat extension = keystoreEntry.getSecurer() == null ? FileFormat.pem : FileFormat.volse;

        String serialized;
        if(FileFormat.pem.equals(extension)) serialized = serializerDer.serialize(keystoreEntry);
        else serialized = serializerVOLSE1.serialize(keystoreEntry);

        try {
            saveSerializedEntry(serialized, alias, extension);
            if(!FileFormat.pem.equals(extension)) return;
            metadataRepository.saveMetadata(alias, keystoreEntry);
        } catch (Exception e){
            removeEntryAndMetadata(alias, e);
            throw new EntryAccessException("Failed to save metadata for alias '%s'."
                    .formatted(alias) + e.getMessage(), e);
        }

    }

    private void removeEntryAndMetadata(String alias, Exception e){
        try{
            delete(alias);
        }catch (Exception rollbackEx){
            e.addSuppressed(rollbackEx);
        }

        try {
            metadataRepository.deleteMetadata(alias);
        }catch (Exception rollbackMetadataEx){
            e.addSuppressed(rollbackMetadataEx);
        }
    }


    @Override
    public Optional<KeystoreEntry> findKeystoreEntry(String alias)
            throws EntryAccessException {

        KeystoreEntry pem = findEntryWithMetadata(alias);
        if(pem != null) return Optional.of(pem);

        KeystoreEntry atomicEntry = findAtomicEntry(alias);
        return Optional.ofNullable(atomicEntry);
    }

    private KeystoreEntry findEntryWithMetadata(String alias) throws EntryAccessException {
        Path pemPath = findAnyExistingPath(alias, FileFormat.pem);
        if(pemPath == null) return null;

        try{
            String serializedEntry = Files.readString(pemPath);
            var metadata = metadataRepository.findMetadata(alias);
            if(metadata == null) throw new EntryAccessException("Irrecoverable entry metadata.");
            byte[] key = serializerDer.extractPublicKey(serializedEntry);

            return KeystoreEntry.unsecured(
                        EntryType.PUBLIC_KEY,
                        metadata.keyAlgorithm(),
                        key);

        } catch (Exception e){
            throw new EntryAccessException("Failed to load entry." + e.getMessage(), e);
        }
    }

    private KeystoreEntry findAtomicEntry(String alias)
            throws EntryAccessException {

        Path anyOther = findAnyExistingPath(alias, FileFormat.volse);
        if(anyOther == null) return null;
        String serialized = loadContent(anyOther);
        return serializerVOLSE1.deserialize(serialized);
    }

    @Override
    public boolean delete(String alias) throws EntryAccessException {
        Path filePath = findAnyExistingPath(alias);
        if(filePath == null) return false;
        try{
            Files.deleteIfExists(filePath);
            metadataRepository.deleteMetadata(alias);
        }catch (IOException e){
            throw new EntryAccessException("'%s' is not accessible"
                    .formatted(alias) + e.getMessage(), e);
        }
        return true;
    }

    private void saveSerializedEntry(String serialized, String alias, FileFormat format)
            throws EntryAccessException {

        Path filePath = toEntryPath(alias, format);
        try {
            Files.writeString(filePath, serialized, StandardOpenOption.CREATE_NEW);
        } catch (IOException e){
            throw new EntryAccessException("Entry cannot be saved. " + e.getMessage(), e);
        }
    }

    private Path findAnyExistingPath(String alias, FileFormat... formats) {

        if(formats == null) formats = new FileFormat[]{
                FileFormat.volse,FileFormat.pem
        };

        for(FileFormat fileFormat: formats){
            Path filePath = toEntryPath(alias, fileFormat);
            boolean fileExists = Files.exists(filePath);
            if(fileExists) return filePath;
        }
        return null;
    }

    private String loadContent(Path filepath) throws EntryAccessException {
        try{
            return Files.readString(filepath);
        }catch (IOException e){
            throw new EntryAccessException("Failed to load entry. "+ e.getMessage(), e);
        }
    }

    private Path toEntryPath(String alias, FileFormat fileFormat) {
        String filename = alias +"."+ fileFormat.name();
        return Path.of(keystorePath.toString(), filename);
    }
}

package dev.ysdaeth.keystore.repository.local;

import dev.ysdaeth.keystore.core.api.KeystoreEntry;
import dev.ysdaeth.keystore.repository.api.EntryAccessException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

class EntryRepositoryMetadata {

    private static final String EXT = ".metadata1";
    private final Path metadataRepository;
    private final MetadataSerializer serializer = new MetadataSerializer();

    public EntryRepositoryMetadata(Path metadataRepository) throws IOException {
        this.metadataRepository = metadataRepository;
        Files.createDirectories(metadataRepository);
    }

    void saveMetadata(String alias, KeystoreEntry entry) throws IOException {
        Path path = createPath(alias);
        EntryMetadata metadata = new EntryMetadata(entry);
        String serialized = serializer.serializeEntryMetadata(metadata);
        Files.writeString(path, serialized);
    }

    EntryMetadata findMetadata(String keyAlias) throws IOException {
        Path path = createPath(keyAlias);
        if(!exists(keyAlias)) return null;
        String metadata = Files.readString(path);
        return serializer.deserializeEntry(metadata);
    }

    boolean deleteMetadata(String alias) throws EntryAccessException {
        Path filepath = createPath(alias);
        try{
            return Files.deleteIfExists(filepath);
        }catch (IOException e){
            throw new EntryAccessException(e.getMessage(), e);
        }
    }

    boolean exists(String alias){
        Path filePath = createPath(alias);
        return Files.exists(filePath);
    }

    Path createPath(String alias){
        String filename = alias + EXT;
        return Path.of(metadataRepository.toString(), filename);
    }



    private static class MetadataSerializer {

        private EntryMetadata deserializeEntry(String serialized) {
            String keyAlg = serialized.trim();
            return new EntryMetadata(keyAlg);
        }

        String serializeEntryMetadata(EntryMetadata metadata){
            return metadata.keyAlgorithm;
        }
    }

    record EntryMetadata(String keyAlgorithm){

        EntryMetadata(KeystoreEntry entry){
            this(entry.getKeyAlg());
        }

    }
}

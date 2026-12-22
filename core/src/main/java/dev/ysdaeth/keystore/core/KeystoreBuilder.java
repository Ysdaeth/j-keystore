package dev.ysdaeth.keystore.core;

import dev.ysdaeth.keystore.repository.api.EntryRepository;
import dev.ysdaeth.keystore.repository.local.EntryRepositoryLocal;
import dev.ysdaeth.keystore.securer.api.EntrySecurer;
import dev.ysdaeth.keystore.securer.api.EntrySecurerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.util.*;

public class KeystoreBuilder {

    private EntryRepository entryRepository;
    private List<EntrySecurerFactory> entrySecurerFactories = null;

    KeystoreBuilder(Path path) throws IOException {
        if(path == null) throw new IllegalArgumentException("Path cannot be null");
        this.entryRepository = new EntryRepositoryLocal(path);
    }

    KeystoreBuilder(EntryRepository repository){
        if(repository == null) throw new IllegalArgumentException("Repository cannot be null");
        this.entryRepository = repository;
    }

    public KeystoreBuilder securers(List<EntrySecurerFactory> factories){
        verifyFactories(factories);
        this.entrySecurerFactories = factories;
        return this;
    }

    public KeystoreBuilder securers(EntrySecurerFactory factory){
        if(factory == null) throw new IllegalArgumentException("Securer factory must not be null");
        this.entrySecurerFactories = List.of(factory);
        return this;
    }

    public KeystoreBuilder securers(EntrySecurer securer) {

        if(securer == null) throw new IllegalArgumentException("Entry securer must not be null");

        EntrySecurerFactory factory = new EntrySecurerFactory(List.of(securer)) {
            @Override
            public EntrySecurer findDefault() {
                return securer;
            }
        };
        return securers(factory);
    }

    public Keystore build(){
        if(entrySecurerFactories == null){
            securers(new DefaultSecurerFactory_PBKDF2_AES_GCM());
        }
        return new Keystore(entryRepository, entrySecurerFactories);
    }

    private static void verifyFactories(List<EntrySecurerFactory> factories)
            throws IllegalArgumentException {

        if(factories == null) throw
                new IllegalArgumentException("Entry securer factories must not be null");

        if(factories.isEmpty()) throw
                new IllegalArgumentException("Entry securer factories must not be empty");

        throwIfDuplicatedSecurers(factories);
    }

    private static void throwIfDuplicatedSecurers(List<EntrySecurerFactory> factories){

        Map<String, EntrySecurerFactory> securerFactoryMap = new HashMap<>();

        for(EntrySecurerFactory factory: factories){
            Set<String> factorySecurers = factory.registeredSecurers();
            for(String securerName: factorySecurers){
                EntrySecurerFactory previousFactory = securerFactoryMap.putIfAbsent(securerName, factory);
                if(previousFactory != null) throwNameEx(factory, securerName, previousFactory);
            }
        }
    }

    private static void throwNameEx(EntrySecurerFactory factory,
                                    String securerName,
                                    EntrySecurerFactory previous){

        String exMsg = """
                Entry securer factory '%s' contains securer with name '%s'
                but this securer name is already registered in factory '%s'
                """
                .formatted(
                factory.getClass().getName(),
                securerName,
                previous.getClass().getName()
        );


        throw new IllegalArgumentException(exMsg);
    }
}

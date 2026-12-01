package dev.ysdaeth.keystore.core;

import dev.ysdaeth.keystore.securer.aes.EntrySecurerAES_GCM;
import dev.ysdaeth.keystore.securer.api.EntrySecurer;
import dev.ysdaeth.keystore.securer.api.EntrySecurerFactory;

import java.util.List;

class DefaultSecurerFactory_PBKDF2_AES_GCM extends EntrySecurerFactory {

    private final EntrySecurer defaultSecurer;

    DefaultSecurerFactory_PBKDF2_AES_GCM(){
        var kdF = new DefaultKeyDeriverFactory();
        EntrySecurer securer = new EntrySecurerAES_GCM(kdF);
        this.defaultSecurer = securer;
        super(List.of(securer));
    }

    @Override
    public EntrySecurer findDefault() {
        return defaultSecurer;
    }

}

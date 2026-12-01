package dev.ysdaeth.keystore.core;


import dev.ysdaeth.keystore.core.api.EntryType;
import dev.ysdaeth.keystore.core.api.UnencryptedEntry;
import dev.ysdaeth.keystore.core.exception.EntryRecoveryException;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

class KeyRevitalizer {

    static Key recoverKey(UnencryptedEntry entry) throws EntryRecoveryException {
        EntryType entryType = entry.getEntryType();

        return switch (entryType){
            case SECRET_KEY -> regenerateSecretKey(entry);
            case PUBLIC_KEY -> regeneratePublic(entry);
            case PRIVATE_KEY -> regeneratePrivate(entry);
        };
    }

     static PublicKey regeneratePublic(UnencryptedEntry entry)
            throws EntryRecoveryException {

        try {
            X509EncodedKeySpec spec = new X509EncodedKeySpec(entry.getKey());
            KeyFactory keyFactory = KeyFactory.getInstance(entry.algorithm());
            return keyFactory.generatePublic(spec);
        } catch (GeneralSecurityException e){
            throw new EntryRecoveryException("Failed to recover entry." + e.getMessage(), e);
        }
    }

     static PrivateKey regeneratePrivate(UnencryptedEntry entry)
            throws EntryRecoveryException {

        try {
            var spec = new PKCS8EncodedKeySpec(entry.getKey());
            KeyFactory keyFactory = KeyFactory.getInstance(entry.algorithm());
            return keyFactory.generatePrivate(spec);
        } catch (GeneralSecurityException e){
            throw new EntryRecoveryException("Failed to recover entry." + e.getMessage(), e);
        }
    }

     static SecretKey regenerateSecretKey(UnencryptedEntry entry){
        return new SecretKeySpec(entry.getKey(),entry.algorithm());
    }

}

package dev.ysdaeth.keystore.repository.local;

import dev.ysdaeth.keystore.core.api.KeystoreEntry;

public class EntrySerializerANS1_DER {
    private static final String BEGIN_PUBLIC = "-----BEGIN PUBLIC KEY-----";
    private static final String END_PUBLIC = "-----END PUBLIC KEY-----";

    public String serialize(KeystoreEntry entry) {
        return BEGIN_PUBLIC + '\n' +
                SerializerUtils.toBase64(entry.getKey()) +'\n' +
                END_PUBLIC;
    }

    public byte[] extractPublicKey(String serialized) {
        if(serialized == null ){
            throw new IllegalArgumentException("Serialized key must not be null");
        }

        String[] content = serialized.split("\n");

        int beginIndex = -1;
        for(int i=0; i<content.length; i++){
            if(!content[i].startsWith(BEGIN_PUBLIC)) continue;
            beginIndex = i;
            break;
        }

        if(beginIndex ==-1) throw new IllegalArgumentException(
                "Serialized key is not public key ANS.1/DER format");

        String keyB64 = null;
        for(int i = beginIndex + 1; i < content.length; i++){
            String line = content[i];
            if(line.isBlank()) continue;
            if(END_PUBLIC.equals(line)) break;
            keyB64 = content[i];
            break;
        }

        if(keyB64 == null) throw new IllegalArgumentException(
                "Serialized key is not public key ANS.1/DER format");

        return SerializerUtils.fromBase64( keyB64 );
    }
}

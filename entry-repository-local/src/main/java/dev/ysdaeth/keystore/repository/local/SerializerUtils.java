package dev.ysdaeth.keystore.repository.local;

import java.util.Base64;

public class SerializerUtils {
    static String toBase64(byte[] bytes){
        return Base64.getEncoder().encodeToString(bytes);
    }

    static byte[] fromBase64(String base64){
        return Base64.getDecoder().decode(base64);
    }
}

package dev.ysdaeth.keystore.repository.api;

/**
 * When you have no permission to access the file, file is not accessible for some reason
 * or just replace for IOEXception but as a runtime exception.
 */
public class EntryAccessException extends RuntimeException {
    public EntryAccessException(String message, Throwable cause) {
        super(message, cause);
    }

    public EntryAccessException(Throwable cause) {
        super(cause);
    }

    public EntryAccessException(String message) {
        super(message);
    }
}

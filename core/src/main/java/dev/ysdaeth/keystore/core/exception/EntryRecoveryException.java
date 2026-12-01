package dev.ysdaeth.keystore.core.exception;

public class EntryRecoveryException extends RuntimeException {
    public EntryRecoveryException(String message) {
        super(message);
    }

    public EntryRecoveryException(String message, Throwable cause) {
        super(message, cause);
    }
}

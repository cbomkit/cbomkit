import java.security.MessageDigest;

class Hash {
    byte[] digest(byte[] message) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(message);
    }
}

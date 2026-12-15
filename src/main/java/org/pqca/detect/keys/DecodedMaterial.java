package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;

/** A key or certificate decoded from an {@link EncodedObject}, before it is mapped to nodes. */
sealed interface DecodedMaterial {
    /** An X.509 certificate in its file encoding, {@code PEM} or {@code DER}. */
    record DecodedCertificate(@Nonnull X509CertificateHolder holder, @Nonnull String format)
            implements DecodedMaterial {}

    /** A public key. Its value is always reported as the DER {@code SubjectPublicKeyInfo}. */
    record DecodedPublicKey(@Nonnull SubjectPublicKeyInfo info) implements DecodedMaterial {}

    /** An unencrypted PKCS#8 or traditional private key. Its bytes are never reported. */
    record DecodedPrivateKey(@Nonnull PrivateKeyInfo info, @Nonnull String format)
            implements DecodedMaterial {}

    /**
     * A private key inside an encrypted envelope, which hides the key algorithm.
     *
     * @param keyType the key type a legacy PEM label names, e.g. {@code RSA}, or {@code null}
     * @param protection how the envelope encrypts the key
     */
    // TODO(sonar-cryptography) Report the envelope's cipher and KDF as securedBy once the key node
    //  can carry them (cbomkit/sonar-cryptography#690, cbomkit-cli#2).
    record EncryptedPrivateKey(
            @Nonnull String format, @Nullable String keyType, @Nonnull Protection protection)
            implements DecodedMaterial {}

    /**
     * An OpenSSH private key. The container stores the public key in clear, even when the private
     * part is encrypted, so the key algorithm is known either way.
     *
     * @param protection the container's cipher and KDF, or {@code null} if it is not encrypted
     */
    record OpenSshPrivateKey(
            @Nullable SubjectPublicKeyInfo publicKey, @Nullable OpenSshCipher protection)
            implements DecodedMaterial {}

    /** How an envelope encrypts a private key, as its encoding names it. */
    sealed interface Protection {}

    /** The encryption scheme of a PKCS#8 {@code EncryptedPrivateKeyInfo}, with its parameters. */
    record Pkcs8Scheme(@Nonnull AlgorithmIdentifier scheme) implements Protection {}

    /** The OpenSSL cipher name of a legacy PEM {@code DEK-Info} header, e.g. {@code AES-256-CBC}. */
    record PemCipher(@Nonnull String cipher) implements Protection {}

    /** The cipher and KDF names of an OpenSSH container, e.g. {@code aes256-ctr} and {@code bcrypt}. */
    record OpenSshCipher(@Nonnull String cipher, @Nonnull String kdf) implements Protection {}
}

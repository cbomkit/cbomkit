package org.cbomkit.cli.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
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
     */
    // TODO(sonar-cryptography) Report the envelope's cipher and KDF as securedBy (cbomkit-cli#2).
    //  The key node has no field for the algorithms that protect it.
    record EncryptedPrivateKey(@Nonnull String format, @Nullable String keyType)
            implements DecodedMaterial {}

    /**
     * An OpenSSH private key. The container stores the public key in clear, even when the private
     * part is encrypted, so the key algorithm is known either way.
     */
    record OpenSshPrivateKey(@Nullable SubjectPublicKeyInfo publicKey) implements DecodedMaterial {}
}

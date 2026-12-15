package org.bouncycastle.test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.concurrent.atomic.AtomicLong;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.fips.FipsDRBG;
import org.bouncycastle.crypto.util.BasicEntropySourceProvider;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * Shared fixtures for the Seal* test suites: BCFIPS provider registration, cached key pairs
 * (one RSA key pair per purpose, as BC FIPS refuses to mix signing and encryption on one modulus)
 * and a small X.509 certificate factory.
 */
public final class SealTestUtil
{
    public static final String BC = "BCFIPS";

    private static final long DAY = 24L * 60 * 60 * 1000;
    private static final AtomicLong SERIAL = new AtomicLong(System.currentTimeMillis());

    private static boolean randomInstalled;

    private static KeyPair rsaCaSignKp;
    private static KeyPair rsaSignKp;
    private static KeyPair rsaEncKp;
    private static KeyPair rsaEncKp2;
    private static KeyPair rsaKtsKp;
    private static KeyPair ecSignKp;
    private static KeyPair ecSignKp2;
    private static KeyPair ecAgreeKp;
    private static KeyPair ecAgreeKp2;

    private SealTestUtil()
    {
    }

    public static synchronized void installProvider()
    {
        if (Security.getProvider(BC) == null)
        {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        if (!randomInstalled)
        {
            // BC FIPS has no implicit default SecureRandom: install an approved DRBG seeded from the JDK.
            SecureRandom entropy = new SecureRandom();
            byte[] nonce = new byte[32];
            entropy.nextBytes(nonce);
            CryptoServicesRegistrar.setSecureRandom(FipsDRBG.SHA512_HMAC
                .fromEntropySource(new BasicEntropySourceProvider(entropy, true))
                .build(nonce, false));
            randomInstalled = true;
        }
    }

    public static KeyPair generateRsa()
        throws Exception
    {
        installProvider();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", BC);
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public static KeyPair generateEc()
        throws Exception
    {
        installProvider();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", BC);
        kpg.initialize(new ECGenParameterSpec("P-256"));
        return kpg.generateKeyPair();
    }

    /** RSA key pair reserved for signing certificates (CA role). */
    public static synchronized KeyPair rsaCaSignKeyPair()
        throws Exception
    {
        if (rsaCaSignKp == null)
        {
            rsaCaSignKp = generateRsa();
        }
        return rsaCaSignKp;
    }

    /** RSA key pair reserved for end-entity signing (CMS SignedData, self-signed certs). */
    public static synchronized KeyPair rsaSignKeyPair()
        throws Exception
    {
        if (rsaSignKp == null)
        {
            rsaSignKp = generateRsa();
        }
        return rsaSignKp;
    }

    /** RSA key pair reserved for key transport (encryption only). */
    public static synchronized KeyPair rsaEncKeyPair()
        throws Exception
    {
        if (rsaEncKp == null)
        {
            rsaEncKp = generateRsa();
        }
        return rsaEncKp;
    }

    /** A second RSA key pair reserved for key transport (encryption only). */
    public static synchronized KeyPair rsaEncKeyPair2()
        throws Exception
    {
        if (rsaEncKp2 == null)
        {
            rsaEncKp2 = generateRsa();
        }
        return rsaEncKp2;
    }

    /** RSA key pair reserved for RSA-KTS-KEM-KWS. */
    public static synchronized KeyPair rsaKtsKeyPair()
        throws Exception
    {
        if (rsaKtsKp == null)
        {
            rsaKtsKp = generateRsa();
        }
        return rsaKtsKp;
    }

    public static synchronized KeyPair ecSignKeyPair()
        throws Exception
    {
        if (ecSignKp == null)
        {
            ecSignKp = generateEc();
        }
        return ecSignKp;
    }

    public static synchronized KeyPair ecSignKeyPair2()
        throws Exception
    {
        if (ecSignKp2 == null)
        {
            ecSignKp2 = generateEc();
        }
        return ecSignKp2;
    }

    public static synchronized KeyPair ecAgreeKeyPair()
        throws Exception
    {
        if (ecAgreeKp == null)
        {
            ecAgreeKp = generateEc();
        }
        return ecAgreeKp;
    }

    public static synchronized KeyPair ecAgreeKeyPair2()
        throws Exception
    {
        if (ecAgreeKp2 == null)
        {
            ecAgreeKp2 = generateEc();
        }
        return ecAgreeKp2;
    }

    public static String sigAlgFor(PrivateKey key)
    {
        return "RSA".equals(key.getAlgorithm()) ? "SHA256withRSA" : "SHA256withECDSA";
    }

    public static ContentSigner signer(PrivateKey key)
        throws Exception
    {
        return new JcaContentSignerBuilder(sigAlgFor(key)).setProvider(BC).build(key);
    }

    public static Date daysFromNow(int days)
    {
        return new Date(System.currentTimeMillis() + days * DAY);
    }

    public static X509Certificate toCert(X509CertificateHolder holder)
        throws Exception
    {
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(holder);
    }

    /**
     * Build a certificate.
     *
     * @param issuer       issuer name
     * @param issuerKey    key the certificate is signed with
     * @param issuerPub    issuer public key (for the authority key identifier), may be null
     * @param subject      subject name
     * @param subjectKey   subject public key
     * @param ca           true for a CA certificate
     * @param keyUsage     key usage bits, or -1 for none
     * @param notBefore    start of validity
     * @param notAfter     end of validity
     * @param nc           name constraints to add (CA certificates only), may be null
     */
    public static X509Certificate makeCert(String issuer, PrivateKey issuerKey, PublicKey issuerPub,
                                           String subject, PublicKey subjectKey, boolean ca, int keyUsage,
                                           Date notBefore, Date notAfter, NameConstraints nc)
        throws Exception
    {
        X509v3CertificateBuilder bldr = new JcaX509v3CertificateBuilder(
            new X500Name(issuer), BigInteger.valueOf(SERIAL.incrementAndGet()), notBefore, notAfter,
            new X500Name(subject), subjectKey);

        JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

        bldr.addExtension(Extension.basicConstraints, true, ca ? new BasicConstraints(true) : new BasicConstraints(false));
        if (keyUsage >= 0)
        {
            bldr.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
        }
        bldr.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(subjectKey));
        if (issuerPub != null)
        {
            bldr.addExtension(Extension.authorityKeyIdentifier, false, extUtils.createAuthorityKeyIdentifier(issuerPub));
        }
        if (nc != null)
        {
            bldr.addExtension(Extension.nameConstraints, true, nc);
        }

        return toCert(bldr.build(signer(issuerKey)));
    }

    public static X509Certificate makeCaCert(String issuer, KeyPair issuerKp, String subject, PublicKey subjectKey,
                                             NameConstraints nc)
        throws Exception
    {
        return makeCert(issuer, issuerKp.getPrivate(), issuerKp.getPublic(), subject, subjectKey, true,
            KeyUsage.keyCertSign | KeyUsage.cRLSign, daysFromNow(-1), daysFromNow(365), nc);
    }

    public static X509Certificate makeSelfSignedCa(String name, KeyPair kp)
        throws Exception
    {
        return makeCaCert(name, kp, name, kp.getPublic(), null);
    }

    public static X509Certificate makeEeCert(String issuer, KeyPair issuerKp, String subject, PublicKey subjectKey,
                                             int keyUsage)
        throws Exception
    {
        return makeCert(issuer, issuerKp.getPrivate(), issuerKp.getPublic(), subject, subjectKey, false,
            keyUsage, daysFromNow(-1), daysFromNow(180), null);
    }

    public static byte[] message(int len)
    {
        byte[] data = new byte[len];
        for (int i = 0; i != data.length; i++)
        {
            data[i] = (byte)('a' + (i % 26));
        }
        return data;
    }
}

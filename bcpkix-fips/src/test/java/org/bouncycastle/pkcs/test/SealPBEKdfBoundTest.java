package org.bouncycastle.pkcs.test;

import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.misc.ScryptParams;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.EncryptionScheme;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBEParameter;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.crypto.util.ScryptConfig;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfoBuilder;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Regression tests for CVE-2026-15055: decrypting a PBE-protected PKCS#8 / PEM private key
 * (JcePKCSPBEInputDecryptorProviderBuilder and JceOpenSSLPKCS8DecryptorProviderBuilder) ran the
 * key derivation with the PBKDF2 / PBKDF1 iteration count or the scrypt N / r / p parameters
 * carried in the unauthenticated encrypted-key container, with no upper bound - a decryption-time
 * CPU / memory exhaustion denial of service on attacker-supplied keys.
 * <p>
 * The attack tests carry a timeout: against an unbounded implementation they would otherwise run
 * the attacker-chosen derivation (billions of iterations, gigabytes of scrypt memory).
 */
public class SealPBEKdfBoundTest
{
    private static final String BC = SealTestUtil.BC;

    private static final String PBE_MAX_ITERATION_COUNT = "org.bouncycastle.pbe.max_iteration_count";
    private static final String PBE_MAX_SCRYPT_MEMORY = "org.bouncycastle.pbe.max_scrypt_memory";

    private static final long ATTACK_TIMEOUT = 60000;

    private static final char[] PASSWORD = "seal-pbe-kdf-bound-password".toCharArray();

    private static final AlgorithmIdentifier HMAC_SHA256 =
        new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE);

    private static PrivateKeyInfo pkInfo;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        pkInfo = PrivateKeyInfo.getInstance(SealTestUtil.ecSignKeyPair().getPrivate().getEncoded());
    }

    // --- helpers -------------------------------------------------------------------------------

    private static PKCS8EncryptedPrivateKeyInfo encryptPbkdf2()
        throws Exception
    {
        return new PKCS8EncryptedPrivateKeyInfoBuilder(pkInfo).build(
            new JcePKCSPBEOutputEncryptorBuilder(NISTObjectIdentifiers.id_aes256_CBC)
                .setPRF(HMAC_SHA256)
                .setProvider(BC)
                .build(PASSWORD));
    }

    private static PKCS8EncryptedPrivateKeyInfo encryptScrypt(int n, int r, int p)
        throws Exception
    {
        return new PKCS8EncryptedPrivateKeyInfoBuilder(pkInfo).build(
            new JcePKCSPBEOutputEncryptorBuilder(new ScryptConfig.Builder(n, r, p).build(), NISTObjectIdentifiers.id_aes256_CBC)
                .setProvider(BC)
                .build(PASSWORD));
    }

    private static PKCS8EncryptedPrivateKeyInfo encryptOpenSsl()
        throws Exception
    {
        return new PKCS8EncryptedPrivateKeyInfoBuilder(pkInfo).build(
            new JceOpenSSLPKCS8EncryptorBuilder(NISTObjectIdentifiers.id_aes256_CBC)
                .setPRF(HMAC_SHA256)
                .setProvider(BC)
                .setPassword(PASSWORD)
                .build());
    }

    private static InputDecryptorProvider pkcsDecryptor()
    {
        return new JcePKCSPBEInputDecryptorProviderBuilder().setProvider(BC).build(PASSWORD);
    }

    private static InputDecryptorProvider openSslDecryptor()
        throws Exception
    {
        return new JceOpenSSLPKCS8DecryptorProviderBuilder().setProvider(BC).build(PASSWORD);
    }

    /**
     * Wrap attacker-chosen KDF parameters in an EncryptedPrivateKeyInfo and parse it back from its
     * DER encoding, as an application importing an untrusted encrypted key would.
     */
    private static PKCS8EncryptedPrivateKeyInfo crafted(AlgorithmIdentifier encAlg)
        throws Exception
    {
        byte[] encoding = new EncryptedPrivateKeyInfo(encAlg, new byte[64]).getEncoded();

        return new PKCS8EncryptedPrivateKeyInfo(encoding);
    }

    private static AlgorithmIdentifier pbes2(ASN1Encodable kdfParams, boolean scrypt)
    {
        KeyDerivationFunc kdf = new KeyDerivationFunc(
            scrypt ? MiscObjectIdentifiers.id_scrypt : PKCSObjectIdentifiers.id_PBKDF2, kdfParams);
        EncryptionScheme scheme = new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CBC, new DEROctetString(new byte[16]));

        return new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, new PBES2Parameters(kdf, scheme));
    }

    private static AlgorithmIdentifier pbkdf2AlgId(BigInteger iterationCount)
    {
        // encoded by hand so counts beyond the int range can be expressed
        ASN1Encodable params = PBKDF2Params.getInstance(new DERSequence(new ASN1Encodable[]{
            new DEROctetString(new byte[16]), new ASN1Integer(iterationCount), HMAC_SHA256 }));

        return pbes2(params, false);
    }

    private static AlgorithmIdentifier scryptAlgId(long n, long r, long p)
    {
        return pbes2(new ScryptParams(new byte[16], BigInteger.valueOf(n), BigInteger.valueOf(r),
            BigInteger.valueOf(p), null), true);
    }

    private static AlgorithmIdentifier pbes1AlgId(int iterationCount)
    {
        return new AlgorithmIdentifier(PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC,
            new PBEParameter(new byte[8], iterationCount));
    }

    private static void assertRejected(PKCS8EncryptedPrivateKeyInfo encInfo, InputDecryptorProvider decryptor,
                                       String expected)
    {
        try
        {
            encInfo.decryptPrivateKeyInfo(decryptor);
            Assert.fail("excessive KDF parameters accepted");
        }
        catch (PKCSException e)
        {
            Assert.assertTrue("unexpected message: " + e.getMessage(), e.getMessage().indexOf(expected) >= 0);
            Assert.assertTrue(e.getCause() instanceof OperatorCreationException);
        }
    }

    private static String setProperty(String name, String value)
    {
        String old = System.getProperty(name);

        System.setProperty(name, value);

        return old;
    }

    private static void restoreProperty(String name, String old)
    {
        if (old == null)
        {
            System.clearProperty(name);
        }
        else
        {
            System.setProperty(name, old);
        }
    }

    // --- JcePKCSPBEInputDecryptorProviderBuilder: PBES2 / PBKDF2 -------------------------------

    @Test
    public void testPbkdf2RoundTripWithDefaultBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = encryptPbkdf2();

        Assert.assertEquals(pkInfo, encInfo.decryptPrivateKeyInfo(pkcsDecryptor()));
    }

    @Test
    public void testPbkdf2IterationCountBound()
        throws Exception
    {
        // The PBES2/PBKDF2 iteration count travels in the unauthenticated encrypted-key container,
        // so it must be bounded before the key-derivation runs. Encrypt with the writer's default
        // count, then decrypt with the bound lowered below it: decryption must be rejected before
        // the derivation rather than honouring an attacker-chosen cost.
        PKCS8EncryptedPrivateKeyInfo encInfo = encryptPbkdf2();

        String old = setProperty(PBE_MAX_ITERATION_COUNT, "1");
        try
        {
            assertRejected(encInfo, pkcsDecryptor(), "greater than 1");
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }

    @Test
    public void testPbkdf2IterationCountAtBoundAccepted()
        throws Exception
    {
        // the writer's default count is 1024: a bound equal to it must still decrypt
        PKCS8EncryptedPrivateKeyInfo encInfo = encryptPbkdf2();

        String old = setProperty(PBE_MAX_ITERATION_COUNT, "1024");
        try
        {
            Assert.assertEquals(pkInfo, encInfo.decryptPrivateKeyInfo(pkcsDecryptor()));
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testPbkdf2ExcessiveIterationCountRejected()
        throws Exception
    {
        assertRejected(crafted(pbkdf2AlgId(BigInteger.valueOf(Integer.MAX_VALUE))), pkcsDecryptor(),
            "iteration count (2147483647) greater than 10000000");
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testPbkdf2OutOfRangeIterationCountRejected()
        throws Exception
    {
        // 2^32 + 2^31 - 1 would silently truncate to a huge int count via intValue()
        assertRejected(crafted(pbkdf2AlgId(BigInteger.ONE.shiftLeft(32).add(BigInteger.valueOf(Integer.MAX_VALUE)))),
            pkcsDecryptor(), "invalid iteration count");
        assertRejected(crafted(pbkdf2AlgId(BigInteger.valueOf(-1))), pkcsDecryptor(), "invalid iteration count");
    }

    // --- JcePKCSPBEInputDecryptorProviderBuilder: PBES2 / scrypt -------------------------------

    @Test
    public void testScryptRoundTripWithDefaultBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = encryptScrypt(1024, 8, 1);

        Assert.assertEquals(pkInfo, encInfo.decryptPrivateKeyInfo(pkcsDecryptor()));
    }

    @Test
    public void testScryptMemoryBoundConfigurable()
        throws Exception
    {
        // N=1024, r=8 needs 128 * 1024 * 8 = 1 MiB of working memory
        PKCS8EncryptedPrivateKeyInfo encInfo = encryptScrypt(1024, 8, 1);

        String old = setProperty(PBE_MAX_SCRYPT_MEMORY, Integer.toString(1024 * 1024));
        try
        {
            Assert.assertEquals(pkInfo, encInfo.decryptPrivateKeyInfo(pkcsDecryptor()));

            System.setProperty(PBE_MAX_SCRYPT_MEMORY, Integer.toString(512 * 1024));

            assertRejected(encInfo, pkcsDecryptor(), "scrypt cost parameters require more than 524288 bytes");
        }
        finally
        {
            restoreProperty(PBE_MAX_SCRYPT_MEMORY, old);
        }
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testScryptExcessiveCostRejected()
        throws Exception
    {
        // N=2^21, r=8: ~2 GiB of scrypt working memory
        assertRejected(crafted(scryptAlgId(1L << 21, 8, 1)), pkcsDecryptor(),
            "scrypt cost parameters require more than 1073741824 bytes");
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testScryptExcessiveBlockSizeRejected()
        throws Exception
    {
        assertRejected(crafted(scryptAlgId(2, 2048, 1)), pkcsDecryptor(),
            "scrypt block size (2048) greater than 1024");
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testScryptExcessiveParallelizationRejected()
        throws Exception
    {
        // small N but p past the memory budget: ~128 * r * p bytes for the B array
        assertRejected(crafted(scryptAlgId(16384, 8, (1L << 20) + 1)), pkcsDecryptor(),
            "scrypt cost parameters require more than 1073741824 bytes");

        // with a 1 MiB budget, N=16 / r=8 is cheap but p=2048 needs a 2 MiB B array - a value the
        // scrypt engine itself accepts, so only the p bound stops it
        String old = setProperty(PBE_MAX_SCRYPT_MEMORY, Integer.toString(1024 * 1024));
        try
        {
            assertRejected(crafted(scryptAlgId(16, 8, 2048)), pkcsDecryptor(),
                "scrypt cost parameters require more than 1048576 bytes");
        }
        finally
        {
            restoreProperty(PBE_MAX_SCRYPT_MEMORY, old);
        }
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testScryptInvalidParametersRejected()
        throws Exception
    {
        assertRejected(crafted(scryptAlgId(0, 8, 1)), pkcsDecryptor(), "invalid scrypt parameters");
        assertRejected(crafted(scryptAlgId(16384, 0, 1)), pkcsDecryptor(), "invalid scrypt parameters");
        assertRejected(crafted(scryptAlgId(16384, 8, 0)), pkcsDecryptor(), "invalid scrypt parameters");
        assertRejected(crafted(scryptAlgId(1L << 32, 8, 1)), pkcsDecryptor(), "invalid scrypt parameters");
        assertRejected(crafted(scryptAlgId(16384, 8, 1L << 32)), pkcsDecryptor(), "invalid scrypt parameters");
    }

    // --- JcePKCSPBEInputDecryptorProviderBuilder: PBES1 / PBKDF1 -------------------------------

    @Test(timeout = ATTACK_TIMEOUT)
    public void testPbes1ExcessiveIterationCountRejected()
        throws Exception
    {
        // PKCS#5 v1.5 PBE is not offered by BCFIPS: use the JVM's default providers.
        InputDecryptorProvider decryptor = new JcePKCSPBEInputDecryptorProviderBuilder().build(PASSWORD);

        assertRejected(crafted(pbes1AlgId(Integer.MAX_VALUE)), decryptor,
            "iteration count (2147483647) greater than 10000000");
    }

    // --- JceOpenSSLPKCS8DecryptorProviderBuilder -----------------------------------------------

    @Test
    public void testOpenSslPbkdf2RoundTripWithDefaultBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = encryptOpenSsl();

        Assert.assertEquals(pkInfo, encInfo.decryptPrivateKeyInfo(openSslDecryptor()));
    }

    @Test
    public void testOpenSslPbkdf2IterationCountBound()
        throws Exception
    {
        PKCS8EncryptedPrivateKeyInfo encInfo = encryptOpenSsl();

        String old = setProperty(PBE_MAX_ITERATION_COUNT, "1");
        try
        {
            assertRejected(encInfo, openSslDecryptor(), "greater than 1");
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testOpenSslPbkdf2ExcessiveIterationCountRejected()
        throws Exception
    {
        assertRejected(crafted(pbkdf2AlgId(BigInteger.valueOf(Integer.MAX_VALUE))), openSslDecryptor(),
            "iteration count (2147483647) greater than 10000000");
        assertRejected(crafted(pbkdf2AlgId(BigInteger.ONE.shiftLeft(40))), openSslDecryptor(),
            "invalid iteration count");
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testOpenSslPbes1ExcessiveIterationCountRejected()
        throws Exception
    {
        // PKCS#5 v1.5 PBE is not offered by BCFIPS: use the JVM's default providers.
        InputDecryptorProvider decryptor = new JceOpenSSLPKCS8DecryptorProviderBuilder().build(PASSWORD);

        assertRejected(crafted(pbes1AlgId(Integer.MAX_VALUE)), decryptor,
            "iteration count (2147483647) greater than 10000000");
    }
}

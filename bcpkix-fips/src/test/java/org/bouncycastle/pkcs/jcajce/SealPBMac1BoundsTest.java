package org.bouncycastle.pkcs.jcajce;

import java.io.OutputStream;
import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.MacCalculator;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Regression tests for CVE-2026-17508: JcePBMac1CalculatorBuilder took the PBKDF2 iteration count
 * and keyLength of an RFC 9579 PBMAC1 parameter set straight from the (not yet authenticated)
 * encoding, with no upper bound. The MAC key has to be derived before the MAC can be checked, so an
 * attacker-chosen iteration count (up to 2^31 - 1) or keyLength (which sizes the PBKDF2 output, one
 * block of iterations per hash-length of key) pinned a CPU core - and a large enough keyLength also
 * overflowed the keyLength * 8 bit-size conversion.
 * <p>
 * These tests sit in the builder's package because PBMAC1Params, the type the parameter-set
 * constructor takes, is package-private here (the JcePBMac1CalculatorProviderBuilder.build() wrapper
 * the upstream test goes through is not available in this release). The attack tests carry a timeout:
 * against an unbounded implementation they would otherwise run the attacker-chosen derivation.
 */
public class SealPBMac1BoundsTest
{
    private static final String BC = SealTestUtil.BC;

    private static final String PBE_MAX_ITERATION_COUNT = "org.bouncycastle.pbe.max_iteration_count";

    private static final long ATTACK_TIMEOUT = 60000;

    private static final char[] PASSWORD = "seal-pbmac1-bound-password".toCharArray();

    private static final byte[] SALT = Strings.toByteArray("seal-pbmac1-salt");

    private static final byte[] DATA = Strings.toByteArray("PBMAC1 protected content");

    private static final AlgorithmIdentifier HMAC_SHA256 =
        new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE);

    @BeforeClass
    public static void setUp()
    {
        SealTestUtil.installProvider();
    }

    // --- helpers -------------------------------------------------------------------------------

    /**
     * Encode an RFC 9579 PBMAC1 parameter set with the given PBKDF2 iteration count and keyLength
     * (absent when null) and parse it back, as a verifier receiving it off the wire would. Encoded by
     * hand so values the PBKDF2Params constructors cannot express can be carried.
     */
    private static PBMAC1Params pbmac1(BigInteger iterationCount, BigInteger keyLength)
        throws Exception
    {
        ASN1EncodableVector kdfParams = new ASN1EncodableVector();
        kdfParams.add(new DEROctetString(SALT));
        kdfParams.add(new ASN1Integer(iterationCount));
        if (keyLength != null)
        {
            kdfParams.add(new ASN1Integer(keyLength));
        }
        kdfParams.add(HMAC_SHA256);

        ASN1EncodableVector params = new ASN1EncodableVector();
        params.add(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBKDF2, new DERSequence(kdfParams)));
        params.add(HMAC_SHA256);

        return PBMAC1Params.getInstance(new DERSequence(params).getEncoded());
    }

    private static PBMAC1Params pbmac1(long iterationCount, long keyLength)
        throws Exception
    {
        return pbmac1(BigInteger.valueOf(iterationCount), BigInteger.valueOf(keyLength));
    }

    private static MacCalculator build(PBMAC1Params params)
        throws OperatorCreationException
    {
        return new JcePBMac1CalculatorBuilder(params).setProvider(BC).build(PASSWORD);
    }

    private static byte[] mac(MacCalculator calculator)
        throws Exception
    {
        OutputStream out = calculator.getOutputStream();

        out.write(DATA);
        out.close();

        return calculator.getMac();
    }

    /**
     * The MAC a sender would compute with HMAC-SHA256 keyed by PBKDF2-HMAC-SHA256 over the test
     * password and salt, using a builder configured locally rather than from received parameters.
     */
    private static byte[] expectedMac(int iterationCount, int keyLength)
        throws Exception
    {
        return mac(new JcePBMac1CalculatorBuilder("HmacSHA256", keyLength * 8)
            .setProvider(BC)
            .setSalt(SALT)
            .setIterationCount(iterationCount)
            .setPrf(JcePBMac1CalculatorBuilder.PRF_SHA256)
            .build(PASSWORD));
    }

    private static void assertRejected(PBMAC1Params params, String expected)
    {
        try
        {
            build(params);
            Assert.fail("excessive PBMAC1 parameters accepted");
        }
        catch (OperatorCreationException e)
        {
            Assert.assertTrue("unexpected message: " + e.getMessage(), e.getMessage().indexOf(expected) >= 0);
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

    // --- legitimate parameters -----------------------------------------------------------------

    @Test
    public void testPbmac1RoundTripWithDefaultBounds()
        throws Exception
    {
        byte[] mac = mac(build(pbmac1(1024, 32)));

        Assert.assertTrue(Arrays.areEqual(expectedMac(1024, 32), mac));
    }

    @Test
    public void testPbmac1KeyLengthAtBoundAccepted()
        throws Exception
    {
        byte[] mac = mac(build(pbmac1(1024, 1024)));

        Assert.assertTrue(Arrays.areEqual(expectedMac(1024, 1024), mac));
    }

    // --- iteration count -----------------------------------------------------------------------

    // A PBMAC1 protection algorithm whose PBKDF2 iteration count exceeds PBE_MAX_ITERATION_COUNT
    // (default 10_000_000) must be rejected by the JCE PBMAC1 builder before running the KDF, not spin
    // PBKDF2 on the attacker-supplied count - a pre-auth CPU DoS on PKCS#12 PFX / CMP PBMAC1 verify.
    @Test(timeout = ATTACK_TIMEOUT)
    public void testPbmac1IterationCountCapped()
        throws Exception
    {
        assertRejected(pbmac1(10000001, 32), "iteration count (10000001) greater than 10000000");
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testPbmac1MaxIntIterationCountRejected()
        throws Exception
    {
        assertRejected(pbmac1(Integer.MAX_VALUE, 32), "iteration count (2147483647) greater than 10000000");
    }

    @Test
    public void testPbmac1IterationCountBoundConfigurable()
        throws Exception
    {
        String old = setProperty(PBE_MAX_ITERATION_COUNT, "1000");
        try
        {
            assertRejected(pbmac1(1024, 32), "iteration count (1024) greater than 1000");

            // a bound equal to the received count must still verify
            System.setProperty(PBE_MAX_ITERATION_COUNT, "1024");

            Assert.assertTrue(Arrays.areEqual(expectedMac(1024, 32), mac(build(pbmac1(1024, 32)))));
        }
        finally
        {
            restoreProperty(PBE_MAX_ITERATION_COUNT, old);
        }
    }

    // --- keyLength -----------------------------------------------------------------------------

    // The MAC key size is taken from the same not-yet-verified KDF parameters as the cost, and sizes
    // the derivation output, so an attacker-supplied keyLength has to be bounded too. It is also
    // multiplied by 8 for the derivation, which overflows for a large enough value.
    @Test(timeout = ATTACK_TIMEOUT)
    public void testPbmac1ExcessiveKeyLengthRejected()
        throws Exception
    {
        // 268435456 makes keyLength * 8 overflow to a negative bit count
        long[] hostile = {1025, 2000, 268435456L};

        for (int i = 0; i != hostile.length; i++)
        {
            assertRejected(pbmac1(1024, hostile[i]), "keyLength " + hostile[i] + " greater than 1024");
        }
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testPbmac1KeyLengthDerivationDoSRejected()
        throws Exception
    {
        // the largest keyLength whose bit size still fits an int: ~2^23 PBKDF2 blocks of 1024
        // iterations each, plus a 256 MiB output buffer, if derived
        assertRejected(pbmac1(1024, 268435455L), "keyLength 268435455 greater than 1024");
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testPbmac1OutOfRangeKeyLengthRejected()
        throws Exception
    {
        BigInteger huge = BigInteger.ONE.shiftLeft(40);

        assertRejected(pbmac1(BigInteger.valueOf(1024), huge), "keyLength " + huge + " greater than 1024");
    }

    @Test
    public void testPbmac1InvalidKeyLengthRejected()
        throws Exception
    {
        assertRejected(pbmac1(1024, 0), "keyLength must be positive");
        assertRejected(pbmac1(1024, -1), "keyLength must be positive");
        assertRejected(pbmac1(BigInteger.valueOf(1024), null), "keyLength must be positive");
    }
}

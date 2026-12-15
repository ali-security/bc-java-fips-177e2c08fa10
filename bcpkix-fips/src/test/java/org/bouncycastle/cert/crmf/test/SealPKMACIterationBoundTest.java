package org.bouncycastle.cert.crmf.test;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.CMPObjectIdentifiers;
import org.bouncycastle.asn1.cmp.PBMParameter;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.cert.cmp.CMPException;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessageBuilder;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.operator.GenericKey;
import org.bouncycastle.operator.MacCalculator;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Regression tests for CVE-2026-59647: the RFC 4211 PKMAC / CMP password-based-MAC builder
 * (PKMACBuilder) ran its iterated hash for the iteration count carried in the unauthenticated
 * PBMParameter of an incoming message with no upper bound unless the caller had supplied an
 * explicit maxIterations ceiling, and accepted a zero / negative count that drives the
 * do-while loop about 2^31 times - a CPU-exhaustion denial of service on verifying an
 * attacker-supplied passwordBasedMac-protected CMP message.
 * <p>
 * The attack tests carry a timeout: against an unbounded implementation they would otherwise run
 * the attacker-chosen (about 2^31) hash iterations.
 */
public class SealPKMACIterationBoundTest
{
    private static final String BC = SealTestUtil.BC;

    private static final String PKMAC_MAX_ITERATION_COUNT = "org.bouncycastle.pkmac.max_iteration_count";

    private static final long ATTACK_TIMEOUT = 60000;

    private static final char[] PASSWORD = "secret".toCharArray();

    private static final AlgorithmIdentifier OWF = new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1);
    private static final AlgorithmIdentifier MAC = new AlgorithmIdentifier(IANAObjectIdentifiers.hmacSHA1, DERNull.INSTANCE);

    @BeforeClass
    public static void setUp()
    {
        SealTestUtil.installProvider();
    }

    // --- helpers -------------------------------------------------------------------------------

    private static PBMParameter pbmParameter(ASN1Integer iterationCount)
    {
        return new PBMParameter(new DEROctetString(new byte[20]), OWF, iterationCount, MAC);
    }

    private static ProtectedPKIMessageBuilder messageBuilder()
    {
        return new ProtectedPKIMessageBuilder(new GeneralName(new X500Name("CN=Sender")),
            new GeneralName(new X500Name("CN=Recipient")))
            .setBody(new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE));
    }

    /**
     * Produce a passwordBasedMac-protected CMP message whose (unauthenticated) protection algorithm
     * declares the given PBMParameter, and parse it back from its DER encoding as a CMP responder
     * receiving it would.
     */
    private static ProtectedPKIMessage hostileMessage(final PBMParameter params)
        throws Exception
    {
        MacCalculator forged = new MacCalculator()
        {
            private final ByteArrayOutputStream bOut = new ByteArrayOutputStream();

            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, params);
            }

            public OutputStream getOutputStream()
            {
                return bOut;
            }

            public byte[] getMac()
            {
                return new byte[20];
            }

            public GenericKey getKey()
            {
                return new GenericKey(getAlgorithmIdentifier(), new byte[20]);
            }
        };

        byte[] encoding = messageBuilder().build(forged).toASN1Structure().getEncoded();

        return new ProtectedPKIMessage(new GeneralPKIMessage(encoding));
    }

    private static void assertVerifyRejected(ProtectedPKIMessage message, String expected)
    {
        Assert.assertTrue(message.hasPasswordBasedMacProtection());
        try
        {
            message.verify(new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(BC)), PASSWORD);
            Assert.fail("hostile PBMParameter iteration count accepted");
        }
        catch (CMPException e)
        {
            Assert.assertTrue("unexpected cause: " + e.getCause(), e.getCause() instanceof IllegalArgumentException);
            Assert.assertTrue("unexpected message: " + e.getCause().getMessage(),
                e.getCause().getMessage().startsWith(expected));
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

    // --- ported from the reference bc-java AllTests.testPKMACIterationCountCeiling --------------

    @Test(timeout = ATTACK_TIMEOUT)
    public void testPKMACIterationCountCeiling()
        throws Exception
    {
        byte[] salt = new byte[20];

        // A PKMACBuilder with no explicit ceiling must still reject an attacker-declared iteration
        // count (from an untrusted CMP PBMParameter) before the iterated hash runs.
        PBMParameter hostile = new PBMParameter(salt, OWF, Integer.MAX_VALUE, MAC);
        try
        {
            new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(hostile);
            Assert.fail("no exception on oversized iteration count");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertTrue(e.getMessage().startsWith("iteration count exceeds limit"));
        }

        // A legitimate count is still accepted.
        PBMParameter benign = new PBMParameter(salt, OWF, 1000, MAC);
        new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(benign);

        // A count that is not positive, or does not fit an int, must be refused too: the iterated hash's
        // do-while runs about 2^31 times for Integer.MIN_VALUE, which is not above any ceiling.
        ASN1Integer[] badCounts = new ASN1Integer[]{
            new ASN1Integer(Integer.MIN_VALUE),
            new ASN1Integer(-1),
            new ASN1Integer(0),
            new ASN1Integer(BigInteger.valueOf(1).shiftLeft(40)) };
        for (int i = 0; i != badCounts.length; i++)
        {
            PBMParameter bad = new PBMParameter(new DEROctetString(salt), OWF, badCounts[i], MAC);
            try
            {
                new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(bad);
                Assert.fail("no exception on iteration count " + badCounts[i].getValue());
            }
            catch (IllegalArgumentException e)
            {
                Assert.assertEquals("iteration count out of range", e.getMessage());
            }

            // the path a CMP responder takes when verifying password-based MAC protection
            try
            {
                new PKMACBuilder(new JcePKMACValuesCalculator()).get(
                    new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, bad), "secret".toCharArray());
                Assert.fail("no exception from get() on iteration count " + badCounts[i].getValue());
            }
            catch (IllegalArgumentException e)
            {
                Assert.assertEquals("iteration count out of range", e.getMessage());
            }
        }
    }

    // --- CMP message verification (ProtectedPKIMessage.verify(PBEMacCalculatorProvider, char[])) -

    @Test
    public void testCmpPasswordBasedMacRoundTrip()
        throws Exception
    {
        // a legitimately protected message (default 1000 iterations) still verifies
        ProtectedPKIMessage message = messageBuilder()
            .build(new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(BC)).build(PASSWORD));

        ProtectedPKIMessage received = new ProtectedPKIMessage(
            new GeneralPKIMessage(message.toASN1Structure().getEncoded()));

        Assert.assertTrue(received.hasPasswordBasedMacProtection());
        Assert.assertTrue(received.verify(new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(BC)), PASSWORD));
        Assert.assertFalse(received.verify(new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(BC)),
            "wrong".toCharArray()));
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testCmpExcessiveIterationCountRejected()
        throws Exception
    {
        assertVerifyRejected(hostileMessage(pbmParameter(new ASN1Integer(Integer.MAX_VALUE))),
            "iteration count exceeds limit (2147483647 > 10000000)");
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testCmpCountJustAboveDefaultCeilingRejected()
        throws Exception
    {
        assertVerifyRejected(hostileMessage(pbmParameter(new ASN1Integer(10000001))),
            "iteration count exceeds limit (10000001 > 10000000)");
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testCmpNegativeIterationCountRejected()
        throws Exception
    {
        assertVerifyRejected(hostileMessage(pbmParameter(new ASN1Integer(Integer.MIN_VALUE))),
            "iteration count out of range");
        assertVerifyRejected(hostileMessage(pbmParameter(new ASN1Integer(-1))),
            "iteration count out of range");
        assertVerifyRejected(hostileMessage(pbmParameter(new ASN1Integer(0))),
            "iteration count out of range");
    }

    @Test(timeout = ATTACK_TIMEOUT)
    public void testCmpOversizedIterationCountRejected()
        throws Exception
    {
        assertVerifyRejected(hostileMessage(pbmParameter(new ASN1Integer(BigInteger.ONE.shiftLeft(40)))),
            "iteration count out of range");
    }

    // --- ceiling configuration -----------------------------------------------------------------

    @Test
    public void testDefaultCeilingBoundaryAccepted()
    {
        // setParameters only validates, it does not run the hash: the default ceiling itself is accepted
        new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(pbmParameter(new ASN1Integer(10000000)));
        new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(pbmParameter(new ASN1Integer(1)));
    }

    @Test
    public void testPropertyLowersDefaultCeiling()
        throws Exception
    {
        String old = setProperty(PKMAC_MAX_ITERATION_COUNT, "500");
        try
        {
            try
            {
                new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(pbmParameter(new ASN1Integer(1000)));
                Assert.fail("count above configured ceiling accepted");
            }
            catch (IllegalArgumentException e)
            {
                Assert.assertEquals("iteration count exceeds limit (1000 > 500)", e.getMessage());
            }

            new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(pbmParameter(new ASN1Integer(500)));

            // the locally configured iteration count is bounded by the same default ceiling
            try
            {
                new PKMACBuilder(new JcePKMACValuesCalculator()).setIterationCount(1000);
                Assert.fail("count above configured ceiling accepted");
            }
            catch (IllegalArgumentException e)
            {
                Assert.assertEquals("iteration count exceeds limit (1000 > 500)", e.getMessage());
            }
        }
        finally
        {
            restoreProperty(PKMAC_MAX_ITERATION_COUNT, old);
        }
    }

    @Test
    public void testPropertyRaisesDefaultCeiling()
    {
        String old = setProperty(PKMAC_MAX_ITERATION_COUNT, "20000000");
        try
        {
            new PKMACBuilder(new JcePKMACValuesCalculator()).setParameters(pbmParameter(new ASN1Integer(15000000)));
        }
        finally
        {
            restoreProperty(PKMAC_MAX_ITERATION_COUNT, old);
        }
    }

    @Test
    public void testExplicitMaxIterationsTakesPrecedence()
    {
        // an explicit ceiling above the default is honoured ...
        new PKMACBuilder(new JcePKMACValuesCalculator(), 20000000)
            .setParameters(pbmParameter(new ASN1Integer(15000000)));

        // ... as is one below it
        try
        {
            new PKMACBuilder(new JcePKMACValuesCalculator(), 500).setParameters(pbmParameter(new ASN1Integer(1000)));
            Assert.fail("count above explicit ceiling accepted");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertEquals("iteration count exceeds limit (1000 > 500)", e.getMessage());
        }

        // the range check applies whatever the ceiling
        try
        {
            new PKMACBuilder(new JcePKMACValuesCalculator(), 20000000)
                .setParameters(pbmParameter(new ASN1Integer(Integer.MIN_VALUE)));
            Assert.fail("negative count accepted");
        }
        catch (IllegalArgumentException e)
        {
            Assert.assertEquals("iteration count out of range", e.getMessage());
        }
    }
}

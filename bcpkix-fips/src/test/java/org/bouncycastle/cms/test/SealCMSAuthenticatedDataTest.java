package org.bouncycastle.cms.test;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.Collection;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthenticatedData;
import org.bouncycastle.cms.CMSAuthenticatedDataGenerator;
import org.bouncycastle.cms.CMSAuthenticatedDataParser;
import org.bouncycastle.cms.CMSAuthenticatedDataStreamGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSRuntimeException;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.RecipientInformationStore;
import org.bouncycastle.cms.jcajce.JceCMSMacCalculatorBuilder;
import org.bouncycastle.cms.jcajce.JceKeyTransAuthenticatedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.util.io.Streams;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * CMS AuthenticatedData (RFC 5652 sec. 9): with authenticated attributes present the MAC covers
 * DER(authAttrs) rather than the content, so the content is bound to the MAC only through the
 * messageDigest attribute. RecipientInformation.getMac() must reject content whose digest no
 * longer matches that attribute (CVE-2026-59642).
 */
public class SealCMSAuthenticatedDataTest
{
    private static final String BC = SealTestUtil.BC;

    private static KeyPair caKp;
    private static KeyPair reciKp;
    private static X509Certificate reciCert;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        caKp = SealTestUtil.rsaCaSignKeyPair();
        reciKp = SealTestUtil.rsaEncKeyPair();
        reciCert = SealTestUtil.makeEeCert("CN=Seal AuthData CA", caKp, "CN=Seal AuthData Recipient",
            reciKp.getPublic(), KeyUsage.keyEncipherment);
    }

    private static RecipientInformation single(RecipientInformationStore store)
    {
        Collection c = store.getRecipients();
        Assert.assertEquals(1, c.size());
        return (RecipientInformation)c.iterator().next();
    }

    private static DigestCalculatorProvider digestProvider()
        throws Exception
    {
        return new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();
    }

    private static CMSAuthenticatedData generateWithAuthAttrs(byte[] data, AlgorithmIdentifier digestAlg)
        throws Exception
    {
        CMSAuthenticatedDataGenerator adGen = new CMSAuthenticatedDataGenerator();
        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));

        return adGen.generate(
            new CMSProcessableByteArray(data),
            new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build(),
            digestProvider().get(digestAlg));
    }

    @Test
    public void testTamperedContentIsRejected()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        DigestCalculatorProvider calcProvider = digestProvider();

        // generate with authenticated attributes (the messageDigest attribute path)
        CMSAuthenticatedData ad = generateWithAuthAttrs(data, new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1));

        // AuthenticatedData authenticates but does not encrypt the content, so the plaintext is
        // present in the encoding. Flip one content byte to simulate an in-transit substitution,
        // leaving authAttrs and the MAC untouched.
        byte[] encoded = ad.getEncoded();
        int idx = indexOf(encoded, data);
        Assert.assertTrue("content not located in encoding", idx >= 0);
        encoded[idx] ^= 0x01;

        CMSAuthenticatedData tampered = new CMSAuthenticatedData(encoded, calcProvider);
        RecipientInformation recipient = single(tampered.getRecipientInfos());

        // read the (tampered) content so the content digest is computed
        byte[] recData = recipient.getContent(new JceKeyTransAuthenticatedRecipient(reciKp.getPrivate()).setProvider(BC));
        Assert.assertFalse("tampered content expected", org.bouncycastle.util.Arrays.areEqual(data, recData));

        try
        {
            recipient.getMac();
            Assert.fail("tampered AuthenticatedData content must not yield a valid MAC");
        }
        catch (CMSRuntimeException e)
        {
            // expected: the recovered content digest no longer matches the messageDigest attribute
        }
    }

    @Test
    public void testTamperedContentIsRejectedStreaming()
        throws Exception
    {
        byte[] data = "Eric H. Echidna streaming".getBytes();

        DigestCalculatorProvider calcProvider = digestProvider();

        CMSAuthenticatedDataStreamGenerator adGen = new CMSAuthenticatedDataStreamGenerator();
        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        OutputStream aOut = adGen.open(bOut,
            new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build(),
            calcProvider.get(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)));
        aOut.write(data);
        aOut.close();

        byte[] encoded = bOut.toByteArray();
        int idx = indexOf(encoded, data);
        Assert.assertTrue("content not located in encoding", idx >= 0);
        encoded[idx] ^= 0x01;

        CMSAuthenticatedDataParser ap = new CMSAuthenticatedDataParser(encoded, calcProvider);
        RecipientInformation recipient = single(ap.getRecipientInfos());

        byte[] recData = Streams.readAll(recipient.getContentStream(
            new JceKeyTransAuthenticatedRecipient(reciKp.getPrivate()).setProvider(BC)).getContentStream());
        Assert.assertFalse("tampered content expected", org.bouncycastle.util.Arrays.areEqual(data, recData));

        // reads the authenticated attributes and the transmitted MAC
        byte[] mac = ap.getMac();
        Assert.assertNotNull(mac);

        try
        {
            recipient.getMac();
            Assert.fail("tampered AuthenticatedData content must not yield a valid MAC");
        }
        catch (CMSRuntimeException e)
        {
            // expected: the recovered content digest no longer matches the messageDigest attribute
        }
        ap.close();
    }

    @Test
    public void testUntamperedContentWithAuthAttrsVerifies()
        throws Exception
    {
        byte[] data = SealTestUtil.message(1500);

        CMSAuthenticatedData ad = generateWithAuthAttrs(data, new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));

        CMSAuthenticatedData parsed = new CMSAuthenticatedData(ad.getEncoded(), digestProvider());
        Assert.assertNotNull(parsed.getAuthAttrs());
        RecipientInformation recipient = single(parsed.getRecipientInfos());

        byte[] recData = recipient.getContent(new JceKeyTransAuthenticatedRecipient(reciKp.getPrivate()).setProvider(BC));
        Assert.assertArrayEquals(data, recData);

        Assert.assertArrayEquals(ad.getMac(), recipient.getMac());

        // getContentDigest() must remain valid after getMac() has consumed the digest (idempotent)
        byte[] contentDigest = recipient.getContentDigest();
        Assert.assertNotNull(contentDigest);
        Assert.assertArrayEquals(parsed.getContentDigest(), contentDigest);
        Assert.assertArrayEquals(contentDigest, recipient.getContentDigest());
    }

    @Test
    public void testUntamperedContentWithAuthAttrsVerifiesStreaming()
        throws Exception
    {
        byte[] data = SealTestUtil.message(2049);

        DigestCalculatorProvider calcProvider = digestProvider();

        CMSAuthenticatedDataStreamGenerator adGen = new CMSAuthenticatedDataStreamGenerator();
        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        OutputStream aOut = adGen.open(bOut,
            new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build(),
            calcProvider.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)));
        aOut.write(data);
        aOut.close();

        CMSAuthenticatedDataParser ap = new CMSAuthenticatedDataParser(bOut.toByteArray(), calcProvider);
        RecipientInformation recipient = single(ap.getRecipientInfos());

        byte[] recData = Streams.readAll(recipient.getContentStream(
            new JceKeyTransAuthenticatedRecipient(reciKp.getPrivate()).setProvider(BC)).getContentStream());
        Assert.assertArrayEquals(data, recData);

        Assert.assertArrayEquals(ap.getMac(), recipient.getMac());

        byte[] contentDigest = recipient.getContentDigest();
        Assert.assertNotNull(contentDigest);
        Assert.assertArrayEquals(ap.getContentDigest(), contentDigest);
        ap.close();
    }

    @Test
    public void testTamperedContentWithoutAuthAttrsChangesMac()
        throws Exception
    {
        // without authenticated attributes the MAC is computed over the content itself, so the
        // messageDigest check does not apply and a tampered content simply yields a different MAC.
        byte[] data = "Eric H. Echidna".getBytes();

        CMSAuthenticatedDataGenerator adGen = new CMSAuthenticatedDataGenerator();
        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));

        CMSAuthenticatedData ad = adGen.generate(
            new CMSProcessableByteArray(data),
            new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build());

        CMSAuthenticatedData parsed = new CMSAuthenticatedData(ad.getEncoded());
        RecipientInformation recipient = single(parsed.getRecipientInfos());
        Assert.assertArrayEquals(data,
            recipient.getContent(new JceKeyTransAuthenticatedRecipient(reciKp.getPrivate()).setProvider(BC)));
        Assert.assertArrayEquals(ad.getMac(), recipient.getMac());
        Assert.assertNull(recipient.getContentDigest());

        byte[] encoded = ad.getEncoded();
        int idx = indexOf(encoded, data);
        Assert.assertTrue("content not located in encoding", idx >= 0);
        encoded[idx] ^= 0x01;

        CMSAuthenticatedData tampered = new CMSAuthenticatedData(encoded);
        recipient = single(tampered.getRecipientInfos());
        recipient.getContent(new JceKeyTransAuthenticatedRecipient(reciKp.getPrivate()).setProvider(BC));
        Assert.assertFalse(org.bouncycastle.util.Arrays.areEqual(ad.getMac(), recipient.getMac()));
    }

    private static int indexOf(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.length - needle.length; i++)
        {
            int j = 0;
            while (j < needle.length && haystack[i + j] == needle[j])
            {
                j++;
            }
            if (j == needle.length)
            {
                return i;
            }
        }
        return -1;
    }
}

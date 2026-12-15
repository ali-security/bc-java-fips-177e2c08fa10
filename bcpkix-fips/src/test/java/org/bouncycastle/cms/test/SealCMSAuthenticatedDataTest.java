package org.bouncycastle.cms.test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.Collection;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AuthenticatedData;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthenticatedData;
import org.bouncycastle.cms.CMSAuthenticatedDataGenerator;
import org.bouncycastle.cms.CMSAuthenticatedDataParser;
import org.bouncycastle.cms.CMSAuthenticatedDataStreamGenerator;
import org.bouncycastle.cms.CMSException;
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
 * longer matches that attribute (CVE-2026-59642). RFC 5652 sec. 9.1 also pairs digestAlgorithm with
 * authAttrs: a message where the two disagree must be rejected rather than have unauthenticated
 * authAttrs handed back as though the MAC covered them (CVE-2026-71888).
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

    // In digestAlgorithm-absent mode the MAC covers only the content, so authAttrs carried
    // in the message play no part in it - a message with digestAlgorithm absent but authAttrs
    // present would otherwise let getAuthAttrs() return attacker-inserted attributes with no
    // authentication behind them at all, from a message whose (genuinely valid) content MAC
    // makes it look fully verified. The streaming AuthenticatedDataParser has no way to notice
    // this itself (authAttrs comes later in the SEQUENCE than the digestAlgorithm choice that
    // already committed the parser to a secureReadable strategy), so CMSAuthenticatedDataParser
    // must cross-check the two once authAttrs is actually read.
    @Test
    public void testDigestAbsentAuthAttrsPresentRejected()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        CMSAuthenticatedDataStreamGenerator adGen = new CMSAuthenticatedDataStreamGenerator();
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();

        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));

        OutputStream aOut = adGen.open(bOut, new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build());
        aOut.write(data);
        aOut.close();

        // A genuine digestAlgorithm-absent message: no digestAlgorithm, no authAttrs, a MAC
        // computed over the content alone.
        ContentInfo original = ContentInfo.getInstance(ASN1Primitive.fromByteArray(bOut.toByteArray()));
        AuthenticatedData authData = AuthenticatedData.getInstance(original.getContent());

        // Forge in an attacker-chosen authAttrs set, leaving digestAlgorithm absent and the
        // (content-only) MAC untouched - the MAC never covered content-type either way.
        ASN1Set forgedAuthAttrs = new DERSet(
            new Attribute(CMSAttributes.contentType, new DERSet(CMSObjectIdentifiers.data)));

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(authData.getVersion());
        v.add(authData.getRecipientInfos());
        v.add(authData.getMacAlgorithm());
        v.add(authData.getEncapsulatedContentInfo());
        v.add(new DERTaggedObject(false, 2, forgedAuthAttrs));
        v.add(authData.getMac());

        ContentInfo forged = new ContentInfo(CMSObjectIdentifiers.authenticatedData, new DLSequence(v));

        // The in-memory CMS wrapper rejects the pairing as a CMSException.
        try
        {
            new CMSAuthenticatedData(forged.getEncoded());
            Assert.fail("CMSAuthenticatedData must reject authAttrs without digestAlgorithm");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Malformed content.", e.getMessage());
        }

        try
        {
            new CMSAuthenticatedData(forged.getEncoded(), digestProvider());
            Assert.fail("CMSAuthenticatedData must reject authAttrs without digestAlgorithm");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Malformed content.", e.getMessage());
        }

        // The streaming parser cannot see the two fields together at construction time, so it
        // cross-checks when authAttrs is finally read. Follow the path a victim application
        // takes: recover the content through the recipient (the content MAC is genuine and
        // verifies), then read the attributes the message claims are authenticated.
        CMSAuthenticatedDataParser ad = new CMSAuthenticatedDataParser(forged.getEncoded());

        RecipientInformation recipient = single(ad.getRecipientInfos());

        byte[] recData = recipient.getContent(new JceKeyTransAuthenticatedRecipient(reciKp.getPrivate()).setProvider(BC));

        Assert.assertArrayEquals(data, recData);

        try
        {
            ad.getAuthAttrs();
            Assert.fail("forged authAttrs must be rejected when digestAlgorithm is absent");
        }
        catch (IOException e)
        {
            Assert.assertEquals("authAttrs presence inconsistent with digestAlgorithm presence", e.getMessage());
        }

        // getMac() reads the attributes on the way past, so the MAC comparison a verifier
        // performs cannot succeed on the forged message either.
        try
        {
            ad.getMac();
            Assert.fail("getMac() must not return a MAC for a message with orphan authAttrs");
        }
        catch (IOException e)
        {
            Assert.assertEquals("authAttrs presence inconsistent with digestAlgorithm presence", e.getMessage());
        }
        ad.close();
    }

    // The mirror of the above: digestAlgorithm present commits the parser to MACing DER(authAttrs),
    // so a message that then omits authAttrs entirely must not be treated as verifiable either.
    @Test
    public void testDigestPresentAuthAttrsAbsentRejected()
        throws Exception
    {
        byte[] data = "Eric H. Echidna".getBytes();

        CMSAuthenticatedDataStreamGenerator adGen = new CMSAuthenticatedDataStreamGenerator();
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        DigestCalculatorProvider calcProvider = digestProvider();

        adGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));

        OutputStream aOut = adGen.open(bOut, new JceCMSMacCalculatorBuilder(CMSAlgorithm.DES_EDE3_CBC).setProvider(BC).build(),
            calcProvider.get(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)));
        aOut.write(data);
        aOut.close();

        ContentInfo original = ContentInfo.getInstance(ASN1Primitive.fromByteArray(bOut.toByteArray()));
        AuthenticatedData authData = AuthenticatedData.getInstance(original.getContent());

        // Strip authAttrs, leave digestAlgorithm in place.
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(authData.getVersion());
        v.add(authData.getRecipientInfos());
        v.add(authData.getMacAlgorithm());
        v.add(new DERTaggedObject(false, 1, authData.getDigestAlgorithm()));
        v.add(authData.getEncapsulatedContentInfo());
        v.add(authData.getMac());

        ContentInfo forged = new ContentInfo(CMSObjectIdentifiers.authenticatedData, new DLSequence(v));

        // The in-memory CMS wrapper rejects the pairing as a CMSException.
        try
        {
            new CMSAuthenticatedData(forged.getEncoded(), calcProvider);
            Assert.fail("CMSAuthenticatedData must reject digestAlgorithm without authAttrs");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Malformed content.", e.getMessage());
        }

        try
        {
            new CMSAuthenticatedData(forged.getEncoded());
            Assert.fail("CMSAuthenticatedData must reject digestAlgorithm without authAttrs");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Malformed content.", e.getMessage());
        }

        CMSAuthenticatedDataParser ad = new CMSAuthenticatedDataParser(forged.getEncoded(), calcProvider);

        RecipientInformation recipient = single(ad.getRecipientInfos());

        recipient.getContent(new JceKeyTransAuthenticatedRecipient(reciKp.getPrivate()).setProvider(BC));

        try
        {
            ad.getAuthAttrs();
            Assert.fail("missing authAttrs must be rejected when digestAlgorithm is present");
        }
        catch (IOException e)
        {
            Assert.assertEquals("authAttrs presence inconsistent with digestAlgorithm presence", e.getMessage());
        }
        ad.close();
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

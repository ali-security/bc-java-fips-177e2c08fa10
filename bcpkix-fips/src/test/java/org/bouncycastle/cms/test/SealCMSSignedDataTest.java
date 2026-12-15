package org.bouncycastle.cms.test;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;

import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.CMSSignedDataParser;
import org.bouncycastle.cms.CMSSignedDataStreamGenerator;
import org.bouncycastle.cms.CMSSignerDigestMismatchException;
import org.bouncycastle.cms.CMSTypedData;
import org.bouncycastle.cms.CMSTypedStream;
import org.bouncycastle.cms.SignerId;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.SignerInformationVerifierProvider;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.util.Store;
import org.bouncycastle.util.io.Streams;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

public class SealCMSSignedDataTest
{
    private static final String BC = SealTestUtil.BC;
    private static final byte[] MSG = SealTestUtil.message(1500);

    private static KeyPair caKp;
    private static X509Certificate caCert;
    private static KeyPair rsaKp;
    private static X509Certificate rsaCert;
    private static KeyPair ecKp;
    private static X509Certificate ecCert;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        caKp = SealTestUtil.rsaCaSignKeyPair();
        caCert = SealTestUtil.makeSelfSignedCa("CN=Seal CMS CA", caKp);
        rsaKp = SealTestUtil.rsaSignKeyPair();
        rsaCert = SealTestUtil.makeEeCert("CN=Seal CMS CA", caKp, "CN=Seal RSA Signer", rsaKp.getPublic(),
            KeyUsage.digitalSignature);
        ecKp = SealTestUtil.ecSignKeyPair();
        ecCert = SealTestUtil.makeEeCert("CN=Seal CMS CA", caKp, "CN=Seal EC Signer", ecKp.getPublic(),
            KeyUsage.digitalSignature);
    }

    private static CMSSignedDataGenerator generator(KeyPair kp, X509Certificate cert)
        throws Exception
    {
        CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
        gen.addSignerInfoGenerator(new JcaSimpleSignerInfoGeneratorBuilder().setProvider(BC)
            .build(SealTestUtil.sigAlgFor(kp.getPrivate()), kp.getPrivate(), cert));
        gen.addCertificates(new JcaCertStore(Arrays.asList(new X509Certificate[]{cert, caCert})));
        return gen;
    }

    private static int verifyAll(CMSSignedData signedData)
        throws Exception
    {
        Store certs = signedData.getCertificates();
        SignerInformationStore signers = signedData.getSignerInfos();
        int count = 0;
        for (Iterator it = signers.getSigners().iterator(); it.hasNext(); )
        {
            SignerInformation signer = (SignerInformation)it.next();
            Collection matches = certs.getMatches(signer.getSID());
            Assert.assertEquals(1, matches.size());
            X509CertificateHolder holder = (X509CertificateHolder)matches.iterator().next();
            Assert.assertTrue(signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(holder)));
            count++;
        }
        return count;
    }

    @Test
    public void testRsaEncapsulatedSignAndVerify()
        throws Exception
    {
        CMSSignedData sd = generator(rsaKp, rsaCert).generate(new CMSProcessableByteArray(MSG), true);

        CMSSignedData parsed = new CMSSignedData(sd.getEncoded());
        Assert.assertEquals(1, verifyAll(parsed));
        Assert.assertArrayEquals(MSG, (byte[])parsed.getSignedContent().getContent());
        Assert.assertEquals(2, parsed.getCertificates().getMatches(null).size());
    }

    @Test
    public void testEcdsaEncapsulatedSignAndVerify()
        throws Exception
    {
        CMSSignedData sd = generator(ecKp, ecCert).generate(new CMSProcessableByteArray(MSG), true);

        CMSSignedData parsed = new CMSSignedData(sd.getEncoded());
        Assert.assertEquals(1, verifyAll(parsed));
        Assert.assertArrayEquals(MSG, (byte[])parsed.getSignedContent().getContent());
    }

    @Test
    public void testRsaDetachedSignAndVerify()
        throws Exception
    {
        CMSSignedData sd = generator(rsaKp, rsaCert).generate(new CMSProcessableByteArray(MSG), false);
        Assert.assertNull(new CMSSignedData(sd.getEncoded()).getSignedContent());

        CMSSignedData parsed = new CMSSignedData(new CMSProcessableByteArray(MSG), sd.getEncoded());
        Assert.assertEquals(1, verifyAll(parsed));
    }

    @Test
    public void testEcdsaDetachedSignAndVerify()
        throws Exception
    {
        CMSSignedData sd = generator(ecKp, ecCert).generate(new CMSProcessableByteArray(MSG), false);

        CMSSignedData parsed = new CMSSignedData(new CMSProcessableByteArray(MSG), sd.getEncoded());
        Assert.assertEquals(1, verifyAll(parsed));
    }

    @Test
    public void testDetachedWithModifiedContentFails()
        throws Exception
    {
        CMSSignedData sd = generator(rsaKp, rsaCert).generate(new CMSProcessableByteArray(MSG), false);

        byte[] tampered = (byte[])MSG.clone();
        tampered[10] ^= 0x01;
        CMSSignedData parsed = new CMSSignedData(new CMSProcessableByteArray(tampered), sd.getEncoded());
        SignerInformation signer = (SignerInformation)parsed.getSignerInfos().getSigners().iterator().next();
        try
        {
            Assert.assertFalse(signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(rsaCert)));
        }
        catch (CMSSignerDigestMismatchException e)
        {
            // expected: message-digest attribute value does not match calculated value
        }
    }

    @Test
    public void testMultipleSignersWithSignedAttributes()
        throws Exception
    {
        DigestCalculatorProvider digProv = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();
        CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
        gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(digProv)
            .build(SealTestUtil.signer(rsaKp.getPrivate()), rsaCert));
        gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(digProv)
            .build(SealTestUtil.signer(ecKp.getPrivate()), ecCert));
        List certList = new ArrayList();
        certList.add(rsaCert);
        certList.add(ecCert);
        gen.addCertificates(new JcaCertStore(certList));

        CMSSignedData sd = gen.generate(new CMSProcessableByteArray(MSG), true);
        CMSSignedData parsed = new CMSSignedData(sd.getEncoded());

        Assert.assertEquals(2, verifyAll(parsed));
        for (Iterator it = parsed.getSignerInfos().getSigners().iterator(); it.hasNext(); )
        {
            SignerInformation signer = (SignerInformation)it.next();
            Assert.assertNotNull(signer.getSignedAttributes().get(CMSAttributes.messageDigest));
            Assert.assertNotNull(signer.getSignedAttributes().get(CMSAttributes.contentType));
            Assert.assertNotNull(signer.getContentDigest());
        }
        // both signers use SHA-256, so a single digest algorithm is listed
        Assert.assertEquals(1, parsed.getDigestAlgorithmIDs().size());
    }

    @Test
    public void testVerifyWithPublicKeyOnly()
        throws Exception
    {
        CMSSignedData sd = generator(ecKp, ecCert).generate(new CMSProcessableByteArray(MSG), true);
        CMSSignedData parsed = new CMSSignedData(sd.getEncoded());
        SignerInformation signer = (SignerInformation)parsed.getSignerInfos().getSigners().iterator().next();

        Assert.assertTrue(signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(ecKp.getPublic())));
    }

    @Test
    public void testWrongSignerKeyDoesNotVerify()
        throws Exception
    {
        CMSSignedData sd = generator(ecKp, ecCert).generate(new CMSProcessableByteArray(MSG), true);
        CMSSignedData parsed = new CMSSignedData(sd.getEncoded());
        SignerInformation signer = (SignerInformation)parsed.getSignerInfos().getSigners().iterator().next();

        KeyPair other = SealTestUtil.ecSignKeyPair2();
        Assert.assertFalse(signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(other.getPublic())));
    }

    @Test
    public void testStreamGeneratedSignedDataParsedAndVerified()
        throws Exception
    {
        DigestCalculatorProvider digProv = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();
        CMSSignedDataStreamGenerator gen = new CMSSignedDataStreamGenerator();
        gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(digProv)
            .build(SealTestUtil.signer(rsaKp.getPrivate()), rsaCert));
        gen.addCertificates(new JcaCertStore(Arrays.asList(new X509Certificate[]{rsaCert})));

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        OutputStream sigOut = gen.open(bOut, true);
        sigOut.write(MSG);
        sigOut.close();

        CMSSignedDataParser sp = new CMSSignedDataParser(digProv, bOut.toByteArray());
        CMSTypedStream signedContent = sp.getSignedContent();
        Assert.assertArrayEquals(MSG, Streams.readAll(signedContent.getContentStream()));

        Store certs = sp.getCertificates();
        int count = 0;
        for (Iterator it = sp.getSignerInfos().getSigners().iterator(); it.hasNext(); )
        {
            SignerInformation signer = (SignerInformation)it.next();
            X509CertificateHolder holder = (X509CertificateHolder)certs.getMatches(signer.getSID()).iterator().next();
            Assert.assertTrue(signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(holder)));
            count++;
        }
        Assert.assertEquals(1, count);

        // the same encoding is also accepted by the non-streaming API
        CMSSignedData sd = new CMSSignedData(bOut.toByteArray());
        CMSTypedData content = sd.getSignedContent();
        Assert.assertArrayEquals(MSG, (byte[])content.getContent());
        Assert.assertEquals(1, verifyAll(sd));
    }

    @Test
    public void testEmptySignersRejected()
        throws Exception
    {
        List certList = new ArrayList();
        certList.add(rsaCert);
        Store certs = new JcaCertStore(certList);

        // Degenerate / certs-only SignedData: certificates but no SignerInfos.
        CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
        gen.addCertificates(certs);

        CMSSignedData s = gen.generate(new CMSProcessableByteArray("attacker payload".getBytes()), true);
        s = new CMSSignedData(s.getEncoded());

        Assert.assertTrue("expected no signers", s.getSignerInfos().getSigners().isEmpty());

        SignerInformationVerifierProvider vProv = new SignerInformationVerifierProvider()
        {
            public SignerInformationVerifier get(SignerId signerId)
                throws OperatorCreationException
            {
                return new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(rsaCert);
            }
        };

        try
        {
            s.verifySignatures(vProv);
            Assert.fail("verifySignatures must reject a SignedData with no signers");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("no signers present in SignedData", e.getMessage());
        }

        try
        {
            s.verifySignatures(vProv, true);
            Assert.fail("verifySignatures must reject a SignedData with no signers");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("no signers present in SignedData", e.getMessage());
        }
    }

    @Test
    public void testVerifySignaturesWithSigner()
        throws Exception
    {
        CMSSignedData sd = generator(rsaKp, rsaCert).generate(new CMSProcessableByteArray(MSG), true);
        CMSSignedData parsed = new CMSSignedData(sd.getEncoded());

        SignerInformationVerifierProvider vProv = new SignerInformationVerifierProvider()
        {
            public SignerInformationVerifier get(SignerId signerId)
                throws OperatorCreationException
            {
                return new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(rsaCert);
            }
        };

        Assert.assertTrue(parsed.verifySignatures(vProv));
        Assert.assertTrue(parsed.verifySignatures(vProv, true));
    }
}

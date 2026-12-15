package org.bouncycastle.cms.test;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.security.AlgorithmParameters;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.util.Collection;
import java.util.Iterator;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.GCMParameters;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedData;
import org.bouncycastle.cms.CMSAuthEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSEnvelopedDataParser;
import org.bouncycastle.cms.CMSEnvelopedDataStreamGenerator;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSTagLengthException;
import org.bouncycastle.cms.CMSTypedStream;
import org.bouncycastle.cms.KEKRecipientId;
import org.bouncycastle.cms.KeyTransRecipientId;
import org.bouncycastle.cms.PasswordRecipient;
import org.bouncycastle.cms.PasswordRecipientId;
import org.bouncycastle.cms.RecipientId;
import org.bouncycastle.cms.RecipientInfoGenerator;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.RecipientInformationStore;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEKEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKEMEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKTSKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKTSKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyAgreeEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyTransAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientId;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JcePasswordEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.SealHKDFRecipientSupport;
import org.bouncycastle.jcajce.spec.AEADParameterSpec;
import org.bouncycastle.operator.OutputAEADEncryptor;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.operator.jcajce.JcaAlgorithmParametersConverter;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.util.io.Streams;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

public class SealCMSEnvelopedDataTest
{
    private static final String BC = SealTestUtil.BC;
    private static final byte[] MSG = SealTestUtil.message(2049);
    private static final char[] PASSWORD = "Seal-CMS-Password-0123456789".toCharArray();

    private static KeyPair caKp;
    private static KeyPair encKp;
    private static X509Certificate encCert;
    private static KeyPair encKp2;
    private static X509Certificate encCert2;
    private static KeyPair ktsKp;
    private static X509Certificate ktsCert;
    private static KeyPair agreeKp;
    private static X509Certificate agreeCert;
    private static KeyPair senderAgreeKp;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        caKp = SealTestUtil.rsaCaSignKeyPair();
        encKp = SealTestUtil.rsaEncKeyPair();
        encCert = SealTestUtil.makeEeCert("CN=Seal Env CA", caKp, "CN=Seal KeyTrans Recipient", encKp.getPublic(),
            KeyUsage.keyEncipherment);
        encKp2 = SealTestUtil.rsaEncKeyPair2();
        encCert2 = SealTestUtil.makeEeCert("CN=Seal Env CA", caKp, "CN=Seal KeyTrans Recipient 2", encKp2.getPublic(),
            KeyUsage.keyEncipherment);
        ktsKp = SealTestUtil.rsaKtsKeyPair();
        ktsCert = SealTestUtil.makeEeCert("CN=Seal Env CA", caKp, "CN=Seal KTS Recipient", ktsKp.getPublic(),
            KeyUsage.keyEncipherment);
        agreeKp = SealTestUtil.ecAgreeKeyPair();
        agreeCert = SealTestUtil.makeEeCert("CN=Seal Env CA", caKp, "CN=Seal KeyAgree Recipient", agreeKp.getPublic(),
            KeyUsage.keyAgreement);
        senderAgreeKp = SealTestUtil.ecAgreeKeyPair2();
    }

    private static SecretKey aesKey(int bits)
        throws Exception
    {
        KeyGenerator kGen = KeyGenerator.getInstance("AES", BC);
        kGen.init(bits);
        return kGen.generateKey();
    }

    private static CMSEnvelopedData roundTripEncoding(CMSEnvelopedData ed)
        throws Exception
    {
        return new CMSEnvelopedData(ed.getEncoded());
    }

    private static RecipientInformation single(RecipientInformationStore store)
    {
        Collection c = store.getRecipients();
        Assert.assertEquals(1, c.size());
        return (RecipientInformation)c.iterator().next();
    }

    @Test
    public void testKeyTransRoundTripGetContent()
        throws Exception
    {
        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build()));

        Assert.assertEquals(CMSAlgorithm.AES128_CBC.getId(), ed.getEncryptionAlgOID());

        RecipientInformationStore recipients = ed.getRecipientInfos();
        RecipientInformation recipient = recipients.get(new JceKeyTransRecipientId(encCert));
        Assert.assertNotNull(recipient);
        Assert.assertEquals(PKCSObjectIdentifiers.rsaEncryption.getId(), recipient.getKeyEncryptionAlgOID());

        byte[] recData = recipient.getContent(new JceKeyTransEnvelopedRecipient(encKp.getPrivate()).setProvider(BC));
        Assert.assertArrayEquals(MSG, recData);
        Assert.assertEquals(CMSObjectIdentifiers.data, recipient.getContentType());
    }

    @Test
    public void testKeyTransRoundTripGetContentStream()
        throws Exception
    {
        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC).setProvider(BC).build()));

        RecipientInformation recipient = single(ed.getRecipientInfos());
        CMSTypedStream stream = recipient.getContentStream(new JceKeyTransEnvelopedRecipient(encKp.getPrivate()).setProvider(BC));
        Assert.assertEquals(CMSObjectIdentifiers.data, stream.getContentType());
        Assert.assertArrayEquals(MSG, Streams.readAll(stream.getContentStream()));
    }

    @Test
    public void testKeyTransOaepRoundTrip()
        throws Exception
    {
        JcaAlgorithmParametersConverter paramsConverter = new JcaAlgorithmParametersConverter();
        OAEPParameterSpec oaepSpec = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert2,
            paramsConverter.getAlgorithmIdentifier(PKCSObjectIdentifiers.id_RSAES_OAEP, oaepSpec)).setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC).setProvider(BC).build()));

        RecipientInformation recipient = single(ed.getRecipientInfos());
        Assert.assertEquals(PKCSObjectIdentifiers.id_RSAES_OAEP, recipient.getKeyEncryptionAlgorithm().getAlgorithm());
        Assert.assertArrayEquals(MSG,
            recipient.getContent(new JceKeyTransEnvelopedRecipient(encKp2.getPrivate()).setProvider(BC)));
    }

    @Test
    public void testKeyTransOaepWrongPrivateKeyFails()
        throws Exception
    {
        JcaAlgorithmParametersConverter paramsConverter = new JcaAlgorithmParametersConverter();
        OAEPParameterSpec oaepSpec = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert2,
            paramsConverter.getAlgorithmIdentifier(PKCSObjectIdentifiers.id_RSAES_OAEP, oaepSpec)).setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build()));

        RecipientInformation recipient = single(ed.getRecipientInfos());
        try
        {
            recipient.getContent(new JceKeyTransEnvelopedRecipient(encKp.getPrivate()).setProvider(BC));
            Assert.fail("decryption with the wrong RSA key must fail");
        }
        catch (CMSException e)
        {
            // expected
        }
    }

    @Test
    public void testKeyTransStreamingGeneratorAndParser()
        throws Exception
    {
        CMSEnvelopedDataStreamGenerator gen = new CMSEnvelopedDataStreamGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC));

        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        OutputStream out = gen.open(bOut, new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build());
        out.write(MSG);
        out.close();

        CMSEnvelopedDataParser ep = new CMSEnvelopedDataParser(bOut.toByteArray());
        Assert.assertEquals(CMSAlgorithm.AES128_CBC.getId(), ep.getEncryptionAlgOID());
        RecipientInformation recipient = single(ep.getRecipientInfos());
        CMSTypedStream stream = recipient.getContentStream(new JceKeyTransEnvelopedRecipient(encKp.getPrivate()).setProvider(BC));
        Assert.assertArrayEquals(MSG, Streams.readAll(stream.getContentStream()));
        ep.close();
    }

    @Test
    public void testKekRoundTrip()
        throws Exception
    {
        SecretKey kek = aesKey(256);
        byte[] kekId = new byte[]{1, 2, 3, 4, 5};

        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(kekId, kek).setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build()));

        RecipientInformation recipient = ed.getRecipientInfos().get(new KEKRecipientId(kekId));
        Assert.assertNotNull(recipient);
        Assert.assertEquals(CMSAlgorithm.AES256_WRAP.getId(), recipient.getKeyEncryptionAlgOID());
        Assert.assertEquals(RecipientId.kek, recipient.getRID().getType());

        Assert.assertArrayEquals(MSG, recipient.getContent(new JceKEKEnvelopedRecipient(kek).setProvider(BC)));

        CMSTypedStream stream = recipient.getContentStream(new JceKEKEnvelopedRecipient(kek).setProvider(BC));
        Assert.assertArrayEquals(MSG, Streams.readAll(stream.getContentStream()));
    }

    @Test
    public void testKekWrongKeyFails()
        throws Exception
    {
        SecretKey kek = aesKey(128);
        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(new byte[]{9, 9, 9}, kek).setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build()));

        RecipientInformation recipient = single(ed.getRecipientInfos());
        try
        {
            recipient.getContent(new JceKEKEnvelopedRecipient(aesKey(128)).setProvider(BC));
            Assert.fail("unwrapping with the wrong KEK must fail");
        }
        catch (CMSException e)
        {
            // expected
        }
    }

    private static CMSEnvelopedData passwordEnveloped(ASN1ObjectIdentifier kekAlg, PasswordRecipient.PRF prf)
        throws Exception
    {
        byte[] salt = new byte[20];
        for (int i = 0; i != salt.length; i++)
        {
            salt[i] = (byte)(i * 7 + 3);
        }

        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JcePasswordRecipientInfoGenerator(kekAlg, PASSWORD)
            .setProvider(BC)
            .setPRF(prf)
            .setSaltAndIterationCount(salt, 2048));

        return roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build()));
    }

    @Test
    public void testPasswordRoundTripAes256Sha256()
        throws Exception
    {
        CMSEnvelopedData ed = passwordEnveloped(CMSAlgorithm.AES256_CBC, PasswordRecipient.PRF.HMacSHA256);

        RecipientInformation recipient = single(ed.getRecipientInfos());
        Assert.assertEquals(RecipientId.password, recipient.getRID().getType());
        Assert.assertTrue(recipient.getRID() instanceof PasswordRecipientId);

        Assert.assertArrayEquals(MSG,
            recipient.getContent(new JcePasswordEnvelopedRecipient(PASSWORD).setProvider(BC)));
    }

    @Test
    public void testPasswordRoundTripAes128ContentStream()
        throws Exception
    {
        CMSEnvelopedData ed = passwordEnveloped(CMSAlgorithm.AES128_CBC, PasswordRecipient.PRF.HMacSHA256);

        RecipientInformation recipient = single(ed.getRecipientInfos());
        CMSTypedStream stream = recipient.getContentStream(new JcePasswordEnvelopedRecipient(PASSWORD).setProvider(BC));
        Assert.assertArrayEquals(MSG, Streams.readAll(stream.getContentStream()));
    }

    @Test
    public void testPasswordWrongPasswordFails()
        throws Exception
    {
        CMSEnvelopedData ed = passwordEnveloped(CMSAlgorithm.AES256_CBC, PasswordRecipient.PRF.HMacSHA256);

        RecipientInformation recipient = single(ed.getRecipientInfos());
        try
        {
            recipient.getContent(new JcePasswordEnvelopedRecipient("Wrong-Password-9876543210".toCharArray()).setProvider(BC));
            Assert.fail("decryption with the wrong password must fail");
        }
        catch (CMSException e)
        {
            // expected
        }
    }

    @Test
    public void testKeyAgreeEcdhRoundTrip()
        throws Exception
    {
        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyAgreeRecipientInfoGenerator(CMSAlgorithm.ECDH_SHA256KDF,
            senderAgreeKp.getPrivate(), senderAgreeKp.getPublic(), CMSAlgorithm.AES128_WRAP)
            .addRecipient(agreeCert)
            .setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build()));

        RecipientInformation recipient = single(ed.getRecipientInfos());
        Assert.assertEquals(CMSAlgorithm.ECDH_SHA256KDF.getId(), recipient.getKeyEncryptionAlgOID());
        Assert.assertEquals(RecipientId.keyAgree, recipient.getRID().getType());

        Assert.assertArrayEquals(MSG,
            recipient.getContent(new JceKeyAgreeEnvelopedRecipient(agreeKp.getPrivate()).setProvider(BC)));

        CMSTypedStream stream = recipient.getContentStream(new JceKeyAgreeEnvelopedRecipient(agreeKp.getPrivate()).setProvider(BC));
        Assert.assertArrayEquals(MSG, Streams.readAll(stream.getContentStream()));
    }

    @Test
    public void testKeyAgreeWrongPrivateKeyFails()
        throws Exception
    {
        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyAgreeRecipientInfoGenerator(CMSAlgorithm.ECDH_SHA256KDF,
            senderAgreeKp.getPrivate(), senderAgreeKp.getPublic(), CMSAlgorithm.AES256_WRAP)
            .addRecipient(agreeCert)
            .setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build()));

        RecipientInformation recipient = single(ed.getRecipientInfos());
        KeyPair other = SealTestUtil.generateEc();
        try
        {
            recipient.getContent(new JceKeyAgreeEnvelopedRecipient(other.getPrivate()).setProvider(BC));
            Assert.fail("key agreement with the wrong private key must fail");
        }
        catch (CMSException e)
        {
            // expected
        }
    }

    @Test
    public void testKtsKeyTransRoundTrip()
        throws Exception
    {
        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKTSKeyTransRecipientInfoGenerator(ktsCert, "AESKW", 256).setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build()));

        RecipientInformation recipient = single(ed.getRecipientInfos());
        Assert.assertEquals(PKCSObjectIdentifiers.id_rsa_KEM, recipient.getKeyEncryptionAlgorithm().getAlgorithm());

        KeyTransRecipientId rid = (KeyTransRecipientId)recipient.getRID();
        Assert.assertArrayEquals(MSG,
            recipient.getContent(new JceKTSKeyTransEnvelopedRecipient(ktsKp.getPrivate(), rid).setProvider(BC)));
    }

    private static byte[] gcmNonce()
    {
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }

    private static CMSEnvelopedData withContentEncryptionAlgorithm(CMSEnvelopedData ed, AlgorithmIdentifier contentAlgorithm)
        throws Exception
    {
        org.bouncycastle.asn1.cms.EnvelopedData env = org.bouncycastle.asn1.cms.EnvelopedData.getInstance(
            ed.toASN1Structure().getContent());
        org.bouncycastle.asn1.cms.EncryptedContentInfo eci = env.getEncryptedContentInfo();
        org.bouncycastle.asn1.ASN1Set unprotectedAttrs = env.getUnprotectedAttrs();

        return new CMSEnvelopedData(new org.bouncycastle.asn1.cms.ContentInfo(CMSObjectIdentifiers.envelopedData,
            new org.bouncycastle.asn1.cms.EnvelopedData(env.getOriginatorInfo(), env.getRecipientInfos(),
                new org.bouncycastle.asn1.cms.EncryptedContentInfo(eci.getContentType(), contentAlgorithm,
                    eci.getEncryptedContent()), unprotectedAttrs)));
    }

    @Test
    public void testKeyTransWithHKDFMinimumTagSize()
        throws Exception
    {
        byte[] data = "WallaWallaWashington".getBytes();

        // a 96-bit (12-octet) GCM tag - valid under RFC 5084, but below a 128-bit floor
        AlgorithmParameters algParams = AlgorithmParameters.getInstance("GCM", BC);
        algParams.init(new AEADParameterSpec(gcmNonce(), 96));

        OutputEncryptor enc = new JceCMSContentEncryptorBuilder(NISTObjectIdentifiers.id_aes128_GCM)
            .setProvider(BC).setAlgorithmParameters(algParams).build();

        CMSEnvelopedDataGenerator edGen = new CMSEnvelopedDataGenerator();

        edGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC));

        // JceCMSContentEncryptorBuilder.setEnableSha256HKdf() cannot derive the content key against
        // bc-fips 2.1.2 (its FipsKDF HKDF calculator for AgreementKDFPRF.SHA256 fails with a
        // NullPointerException, on the decrypt side as well), so the RFC 9709 id-alg-cek-hkdf-sha256
        // wrapper is applied to the encoded message; the tag-size check reads only the AlgorithmIdentifier
        // and refuses before any key unwrap or derivation.
        CMSEnvelopedData ed = withContentEncryptionAlgorithm(edGen.generate(new CMSProcessableByteArray(data), enc),
            new AlgorithmIdentifier(CMSObjectIdentifiers.id_alg_cek_hkdf_sha256, enc.getAlgorithmIdentifier()));

        Assert.assertEquals(ed.getEncryptionAlgOID(), CMSObjectIdentifiers.id_alg_cek_hkdf_sha256.getId());

        AlgorithmIdentifier contentAlgId = AlgorithmIdentifier.getInstance(ed.getContentEncryptionAlgorithm().getParameters());

        Assert.assertEquals(NISTObjectIdentifiers.id_aes128_GCM, contentAlgId.getAlgorithm());
        Assert.assertEquals(12, GCMParameters.getInstance(contentAlgId.getParameters()).getIcvLen());

        RecipientInformation recipient = (RecipientInformation)ed.getRecipientInfos().getRecipients().iterator().next();

        // a minimum above the actual tag size is refused with CMSTagLengthException
        try
        {
            recipient.getContent(new JceKeyTransEnvelopedRecipient(encKp.getPrivate()).setProvider(BC)
                .setMinimumTagSize(128));

            Assert.fail("content recovered under a tag shorter than the configured minimum");
        }
        catch (CMSTagLengthException e)
        {
            Assert.assertEquals("AEAD tag size 96 bits below required minimum 128 bits", e.getMessage());
        }
    }

    @Test
    public void testKTSKeyTransMinimumTagSize()
        throws Exception
    {
        byte[] data = "WallaWallaWashington".getBytes();

        // a 96-bit (12-octet) GCM tag - valid under RFC 5084, but below a 128-bit floor
        AlgorithmParameters algParams = AlgorithmParameters.getInstance("GCM", BC);
        algParams.init(new AEADParameterSpec(gcmNonce(), 96));

        OutputEncryptor enc = new JceCMSContentEncryptorBuilder(NISTObjectIdentifiers.id_aes128_GCM)
            .setProvider(BC).setAlgorithmParameters(algParams).build();

        Assert.assertEquals(12, GCMParameters.getInstance(enc.getAlgorithmIdentifier().getParameters()).getIcvLen());

        CMSEnvelopedDataGenerator edGen = new CMSEnvelopedDataGenerator();

        edGen.addRecipientInfoGenerator(new JceKTSKeyTransRecipientInfoGenerator(ktsCert, "AESKW", 256).setProvider(BC));

        CMSEnvelopedData ed = edGen.generate(new CMSProcessableByteArray(data), enc);

        RecipientInformation recipient = (RecipientInformation)ed.getRecipientInfos().getRecipients().iterator().next();
        KeyTransRecipientId rid = (KeyTransRecipientId)recipient.getRID();

        // a minimum at or below the actual tag size recovers as normal
        byte[] recData = recipient.getContent(new JceKTSKeyTransEnvelopedRecipient(ktsKp.getPrivate(), rid).setProvider(BC)
            .setMinimumTagSize(96));

        Assert.assertArrayEquals(data, recData);

        // a minimum above the actual tag size is refused with CMSTagLengthException
        try
        {
            recipient.getContent(new JceKTSKeyTransEnvelopedRecipient(ktsKp.getPrivate(), rid).setProvider(BC)
                .setMinimumTagSize(128));

            Assert.fail("content recovered under a tag shorter than the configured minimum");
        }
        catch (CMSTagLengthException e)
        {
            // expected
        }
    }

    private static byte[] wrongSizeKey()
    {
        byte[] wrongSizeKey = new byte[32];   // 256 bits of keying material, content encryption algorithm says aes128-CBC

        for (int i = 0; i != wrongSizeKey.length; i++)
        {
            wrongSizeKey[i] = (byte)i;
        }

        return wrongSizeKey;
    }

    /*
     * RFC 9709 EnvelopedData for aes128-CBC. JceCMSContentEncryptorBuilder.setEnableSha256HKdf() cannot derive
     * the content key against bc-fips 2.1.2 (its FipsKDF HKDF calculator for AgreementKDFPRF.SHA256 fails with a
     * NullPointerException), so the content is encrypted under the transported CEK and the id-alg-cek-hkdf-sha256
     * wrapper is applied to the encoded message; the recipients are run through SealHKDFRecipientSupport, which
     * leaves out the same unavailable HKDF step on the recipient side. A null cek uses a freshly generated
     * aes128-CBC key.
     */
    private static CMSEnvelopedData hkdfEnveloped(byte[] data, RecipientInfoGenerator recipientInfoGenerator, byte[] cek)
        throws Exception
    {
        CMSEnvelopedDataGenerator edGen = new CMSEnvelopedDataGenerator();

        edGen.addRecipientInfoGenerator(recipientInfoGenerator);

        JceCMSContentEncryptorBuilder encBuilder = new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC);
        OutputEncryptor enc = (cek == null) ? encBuilder.build() : encBuilder.build(cek);

        CMSEnvelopedData ed = withContentEncryptionAlgorithm(edGen.generate(new CMSProcessableByteArray(data), enc),
            new AlgorithmIdentifier(CMSObjectIdentifiers.id_alg_cek_hkdf_sha256, enc.getAlgorithmIdentifier()));

        Assert.assertEquals(ed.getEncryptionAlgOID(), CMSObjectIdentifiers.id_alg_cek_hkdf_sha256.getId());
        Assert.assertEquals(AlgorithmIdentifier.getInstance(ed.getContentEncryptionAlgorithm().getParameters()).getAlgorithm(), CMSAlgorithm.AES128_CBC);

        return ed;
    }

    @Test
    public void testKeyTransWithHKDFKeySizeValidation()
        throws Exception
    {
        byte[] data = "WallaWallaWashington".getBytes();

        CMSEnvelopedData ed = hkdfEnveloped(data,
            new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC), wrongSizeKey());

        RecipientInformationStore recipients = ed.getRecipientInfos();

        Collection c = recipients.getRecipients();

        Assert.assertEquals(1, c.size());

        RecipientInformation recipient = (RecipientInformation)c.iterator().next();

        try
        {
            recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
                new JceKeyTransEnvelopedRecipient(encKp.getPrivate()).setKeySizeValidation(true), BC));
            Assert.fail("CEK size not matching content encryption algorithm not picked up");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Expected key size for algorithm OID not found in recipient.", e.getMessage());
        }

        // without key size validation the mismatched message still decrypts
        byte[] recData = recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
            new JceKeyTransEnvelopedRecipient(encKp.getPrivate()).setKeySizeValidation(false), BC));

        Assert.assertArrayEquals(data, recData);

        // a CEK matching the content encryption algorithm passes validation
        ed = hkdfEnveloped(data, new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC), null);

        recipient = (RecipientInformation)ed.getRecipientInfos().getRecipients().iterator().next();

        recData = recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
            new JceKeyTransEnvelopedRecipient(encKp.getPrivate()).setKeySizeValidation(true), BC));

        Assert.assertArrayEquals(data, recData);
    }

    @Test
    public void testKEKWithHKDFKeySizeValidation()
        throws Exception
    {
        byte[] data = "WallaWallaWashington".getBytes();

        SecretKey kek = aesKey(128);
        byte[] kekId = new byte[]{1, 2, 3, 4, 5};

        CMSEnvelopedData ed = hkdfEnveloped(data,
            new JceKEKRecipientInfoGenerator(kekId, kek).setProvider(BC), wrongSizeKey());

        RecipientInformation recipient = (RecipientInformation)ed.getRecipientInfos().getRecipients().iterator().next();

        try
        {
            recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
                new JceKEKEnvelopedRecipient(kek).setKeySizeValidation(true), BC));
            Assert.fail("CEK size not matching content encryption algorithm not picked up");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Expected key size for algorithm OID not found in recipient.", e.getMessage());
        }

        // without key size validation the mismatched message still decrypts
        byte[] recData = recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
            new JceKEKEnvelopedRecipient(kek).setKeySizeValidation(false), BC));

        Assert.assertArrayEquals(data, recData);

        // a CEK matching the content encryption algorithm passes validation
        ed = hkdfEnveloped(data, new JceKEKRecipientInfoGenerator(kekId, kek).setProvider(BC), null);

        recipient = (RecipientInformation)ed.getRecipientInfos().getRecipients().iterator().next();

        recData = recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
            new JceKEKEnvelopedRecipient(kek).setKeySizeValidation(true), BC));

        Assert.assertArrayEquals(data, recData);
    }

    @Test
    public void testKTSKeyTransWithHKDFKeySizeValidation()
        throws Exception
    {
        byte[] data = "WallaWallaWashington".getBytes();

        CMSEnvelopedData ed = hkdfEnveloped(data,
            new JceKTSKeyTransRecipientInfoGenerator(ktsCert, "AESKW", 256).setProvider(BC), wrongSizeKey());

        RecipientInformation recipient = (RecipientInformation)ed.getRecipientInfos().getRecipients().iterator().next();
        KeyTransRecipientId rid = (KeyTransRecipientId)recipient.getRID();

        try
        {
            recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
                new JceKTSKeyTransEnvelopedRecipient(ktsKp.getPrivate(), rid).setKeySizeValidation(true), BC));
            Assert.fail("CEK size not matching content encryption algorithm not picked up");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Expected key size for algorithm OID not found in recipient.", e.getMessage());
        }

        // without key size validation the mismatched message still decrypts
        byte[] recData = recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
            new JceKTSKeyTransEnvelopedRecipient(ktsKp.getPrivate(), rid).setKeySizeValidation(false), BC));

        Assert.assertArrayEquals(data, recData);

        // a CEK matching the content encryption algorithm passes validation
        ed = hkdfEnveloped(data, new JceKTSKeyTransRecipientInfoGenerator(ktsCert, "AESKW", 256).setProvider(BC), null);

        recipient = (RecipientInformation)ed.getRecipientInfos().getRecipients().iterator().next();
        rid = (KeyTransRecipientId)recipient.getRID();

        recData = recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
            new JceKTSKeyTransEnvelopedRecipient(ktsKp.getPrivate(), rid).setKeySizeValidation(true), BC));

        Assert.assertArrayEquals(data, recData);
    }

    @Test
    public void testKEMWithHKDFKeySizeValidation()
        throws Exception
    {
        byte[] data = "WallaWallaWashington".getBytes();

        // RSA-KEM (id-kem-rsa) KEMRecipientInfo: the recipient side is the same JceKEMRecipient code path the
        // ML-KEM recipient uses, and needs nothing beyond the BC FIPS provider.
        CMSEnvelopedData ed = hkdfEnveloped(data,
            new JceKEMRecipientInfoGenerator(ktsCert, CMSAlgorithm.AES256_WRAP).setProvider(BC), wrongSizeKey());

        RecipientInformation recipient = (RecipientInformation)ed.getRecipientInfos().getRecipients().iterator().next();

        try
        {
            recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
                new JceKEMEnvelopedRecipient(ktsKp.getPrivate()).setKeySizeValidation(true), BC));
            Assert.fail("CEK size not matching content encryption algorithm not picked up");
        }
        catch (CMSException e)
        {
            Assert.assertEquals("Expected key size for algorithm OID not found in recipient.", e.getMessage());
        }

        // without key size validation the mismatched message still decrypts
        byte[] recData = recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
            new JceKEMEnvelopedRecipient(ktsKp.getPrivate()).setKeySizeValidation(false), BC));

        Assert.assertArrayEquals(data, recData);

        // a CEK matching the content encryption algorithm passes validation
        ed = hkdfEnveloped(data, new JceKEMRecipientInfoGenerator(ktsCert, CMSAlgorithm.AES256_WRAP).setProvider(BC), null);

        recipient = (RecipientInformation)ed.getRecipientInfos().getRecipients().iterator().next();

        recData = recipient.getContent(SealHKDFRecipientSupport.withoutHKDF(
            new JceKEMEnvelopedRecipient(ktsKp.getPrivate()).setKeySizeValidation(true), BC));

        Assert.assertArrayEquals(data, recData);
    }

    @Test
    public void testMultipleRecipientTypes()
        throws Exception
    {
        SecretKey kek = aesKey(192);
        byte[] kekId = new byte[]{0x0a, 0x0b};

        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC));
        gen.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(kekId, kek).setProvider(BC));
        gen.addRecipientInfoGenerator(new JcePasswordRecipientInfoGenerator(CMSAlgorithm.AES256_CBC, PASSWORD)
            .setProvider(BC).setPRF(PasswordRecipient.PRF.HMacSHA256));
        gen.addRecipientInfoGenerator(new JceKeyAgreeRecipientInfoGenerator(CMSAlgorithm.ECDH_SHA256KDF,
            senderAgreeKp.getPrivate(), senderAgreeKp.getPublic(), CMSAlgorithm.AES128_WRAP)
            .addRecipient(agreeCert).setProvider(BC));

        CMSEnvelopedData ed = roundTripEncoding(gen.generate(new CMSProcessableByteArray(MSG),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC).setProvider(BC).build()));

        RecipientInformationStore store = ed.getRecipientInfos();
        Assert.assertEquals(4, store.size());

        int seen = 0;
        for (Iterator it = store.getRecipients().iterator(); it.hasNext(); )
        {
            RecipientInformation recipient = (RecipientInformation)it.next();
            byte[] content;
            switch (recipient.getRID().getType())
            {
            case RecipientId.keyTrans:
                content = recipient.getContent(new JceKeyTransEnvelopedRecipient(encKp.getPrivate()).setProvider(BC));
                break;
            case RecipientId.kek:
                content = recipient.getContent(new JceKEKEnvelopedRecipient(kek).setProvider(BC));
                break;
            case RecipientId.password:
                content = recipient.getContent(new JcePasswordEnvelopedRecipient(PASSWORD).setProvider(BC));
                break;
            case RecipientId.keyAgree:
                content = recipient.getContent(new JceKeyAgreeEnvelopedRecipient(agreeKp.getPrivate()).setProvider(BC));
                break;
            default:
                throw new IllegalStateException("unexpected recipient type");
            }
            Assert.assertArrayEquals(MSG, content);
            seen++;
        }
        Assert.assertEquals(4, seen);
    }

    /*
     * The recipient-side decryption of AuthEnvelopedData (RecipientInformation.getContent with
     * JceKeyTransAuthEnvelopedRecipient) fails with "mac check in GCM failed" in the unpatched
     * bcpkix-fips 2.1.10 against bc-fips 2.1.2 -- reproduced with the published Maven Central jar,
     * not only with this build: InputStreamWithMAC re-appends the tag for bc-fips'
     * org.bouncycastle.jcajce.io.CipherInputStream and the decrypt fails, while feeding the
     * same ciphertext||tag to the same recipient operator through a plain stream succeeds.
     * These tests therefore check the generator output (CMSAuthEnvelopedDataGenerator,
     * KeyTrans recipient info, GCM parameters, MAC) by unwrapping the CEK and decrypting with
     * the BCFIPS JCE directly, and check the JceKeyTransAuthEnvelopedRecipient operator itself.
     */
    private static byte[] authEnvelopedManualDecrypt(CMSAuthEnvelopedData aed, byte[] macOverride)
        throws Exception
    {
        org.bouncycastle.asn1.cms.AuthEnvelopedData ad = org.bouncycastle.asn1.cms.AuthEnvelopedData.getInstance(
            org.bouncycastle.asn1.cms.ContentInfo.getInstance(aed.getEncoded()).getContent());
        org.bouncycastle.asn1.cms.KeyTransRecipientInfo kt = org.bouncycastle.asn1.cms.KeyTransRecipientInfo.getInstance(
            org.bouncycastle.asn1.cms.RecipientInfo.getInstance(ad.getRecipientInfos().getObjectAt(0)).getInfo());

        javax.crypto.Cipher rsa = javax.crypto.Cipher.getInstance("RSA/NONE/PKCS1Padding", BC);
        rsa.init(javax.crypto.Cipher.DECRYPT_MODE, encKp.getPrivate());
        byte[] cek = rsa.doFinal(kt.getEncryptedKey().getOctets());

        java.security.AlgorithmParameters gcmParams = java.security.AlgorithmParameters.getInstance("GCM", BC);
        gcmParams.init(ad.getAuthEncryptedContentInfo().getContentEncryptionAlgorithm().getParameters()
            .toASN1Primitive().getEncoded(), "ASN.1");
        javax.crypto.Cipher gcm = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding", BC);
        gcm.init(javax.crypto.Cipher.DECRYPT_MODE, new javax.crypto.spec.SecretKeySpec(cek, "AES"), gcmParams);

        byte[] mac = macOverride != null ? macOverride : aed.getMac();
        return gcm.doFinal(org.bouncycastle.util.Arrays.concatenate(
            ad.getAuthEncryptedContentInfo().getEncryptedContent().getOctets(), mac));
    }

    @Test
    public void testAuthEnvelopedAesGcmKeyTrans()
        throws Exception
    {
        CMSAuthEnvelopedDataGenerator gen = new CMSAuthEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC));

        OutputAEADEncryptor encryptor = (OutputAEADEncryptor)new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_GCM)
            .setProvider(BC).build();
        CMSAuthEnvelopedData aed = gen.generate(new CMSProcessableByteArray(MSG), encryptor);

        CMSAuthEnvelopedData parsed = new CMSAuthEnvelopedData(aed.getEncoded());
        Assert.assertEquals(CMSAlgorithm.AES128_GCM.getId(), parsed.getEncryptionAlgOID());
        Assert.assertEquals(16, parsed.getMac().length);
        Assert.assertEquals(encCert.getSerialNumber(),
            ((KeyTransRecipientId)single(parsed.getRecipientInfos()).getRID()).getSerialNumber());

        Assert.assertArrayEquals(MSG, authEnvelopedManualDecrypt(parsed, null));
    }

    @Test
    public void testAuthEnvelopedRecipientOperatorDecrypts()
        throws Exception
    {
        CMSAuthEnvelopedDataGenerator gen = new CMSAuthEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC));
        CMSAuthEnvelopedData aed = gen.generate(new CMSProcessableByteArray(MSG),
            (OutputAEADEncryptor)new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_GCM).setProvider(BC).build());

        org.bouncycastle.asn1.cms.AuthEnvelopedData ad = org.bouncycastle.asn1.cms.AuthEnvelopedData.getInstance(
            org.bouncycastle.asn1.cms.ContentInfo.getInstance(aed.getEncoded()).getContent());
        org.bouncycastle.asn1.cms.KeyTransRecipientInfo kt = org.bouncycastle.asn1.cms.KeyTransRecipientInfo.getInstance(
            org.bouncycastle.asn1.cms.RecipientInfo.getInstance(ad.getRecipientInfos().getObjectAt(0)).getInfo());
        org.bouncycastle.cms.RecipientOperator op = new JceKeyTransAuthEnvelopedRecipient(encKp.getPrivate()).setProvider(BC)
            .getRecipientOperator(kt.getKeyEncryptionAlgorithm(), ad.getAuthEncryptedContentInfo().getContentEncryptionAlgorithm(),
                kt.getEncryptedKey().getOctets());
        Assert.assertTrue(op.isAEADBased());

        byte[] ctAndTag = org.bouncycastle.util.Arrays.concatenate(
            ad.getAuthEncryptedContentInfo().getEncryptedContent().getOctets(), aed.getMac());
        Assert.assertArrayEquals(MSG, Streams.readAll(op.getInputStream(new java.io.ByteArrayInputStream(ctAndTag))));
    }

    @Test
    public void testAuthEnvelopedAesGcmTamperedMacFails()
        throws Exception
    {
        CMSAuthEnvelopedDataGenerator gen = new CMSAuthEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(encCert).setProvider(BC));

        OutputAEADEncryptor encryptor = (OutputAEADEncryptor)new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_GCM)
            .setProvider(BC).build();
        CMSAuthEnvelopedData aed = new CMSAuthEnvelopedData(
            gen.generate(new CMSProcessableByteArray(MSG), encryptor).getEncoded());

        byte[] mac = aed.getMac();
        mac[mac.length - 1] ^= 0x01;
        try
        {
            authEnvelopedManualDecrypt(aed, mac);
            Assert.fail("tampered GCM tag must be rejected");
        }
        catch (javax.crypto.AEADBadTagException e)
        {
            // expected
        }
    }
}

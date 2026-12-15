package org.bouncycastle.cms.test;

import java.io.ByteArrayInputStream;
import java.security.AlgorithmParameters;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cms.AuthEnvelopedData;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.EncryptedContentInfo;
import org.bouncycastle.asn1.cms.EnvelopedData;
import org.bouncycastle.asn1.cms.GCMParameters;
import org.bouncycastle.asn1.cms.KEKRecipientInfo;
import org.bouncycastle.asn1.cms.KeyTransRecipientInfo;
import org.bouncycastle.asn1.cms.RecipientInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedData;
import org.bouncycastle.cms.CMSAuthEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSTagLengthException;
import org.bouncycastle.cms.KEKRecipient;
import org.bouncycastle.cms.KeyTransRecipient;
import org.bouncycastle.cms.KeyTransRecipientId;
import org.bouncycastle.cms.PasswordRecipient;
import org.bouncycastle.cms.Recipient;
import org.bouncycastle.cms.RecipientInfoGenerator;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.RecipientOperator;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEKEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKTSKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKTSKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyAgreeEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyTransAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JcePasswordEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;
import org.bouncycastle.jcajce.spec.AEADParameterSpec;
import org.bouncycastle.operator.OutputAEADEncryptor;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.test.SealTestUtil;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.io.Streams;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * CMS AuthEnvelopedData (RFC 5083/5084): the AEAD tag length is carried in the unauthenticated
 * content-encryption AlgorithmIdentifier (GCMParameters/CCMParameters icvLen), so an attacker can
 * truncate the tag (e.g. to 4 octets) and re-encode the parameters to match. The Jce recipients
 * accept a caller-chosen minimum tag size (setMinimumTagSize) and refuse shorter tags with
 * CMSTagLengthException before any key unwrap or decryption (CVE-2026-12802).
 * <p>
 * RecipientInformation.getContent() on AuthEnvelopedData cannot complete a successful decrypt
 * against bc-fips 2.1.2 (see SealCMSEnvelopedDataTest), so where the upstream tests recover
 * AuthEnvelopedData content through getContent() these tests recover it through the recipient's
 * RecipientOperator over ciphertext||tag instead; refusals are still driven through getContent().
 */
public class SealCMSAuthEnvelopedDataTest
{
    private static final String BC = SealTestUtil.BC;
    private static final char[] PASSWORD = "Seal-CMS-Password-0123456789".toCharArray();

    private static final SecureRandom random = new SecureRandom();

    private static KeyPair caKp;
    private static KeyPair reciKp;
    private static X509Certificate reciCert;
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
        reciKp = SealTestUtil.rsaEncKeyPair();
        reciCert = SealTestUtil.makeEeCert("CN=Seal AuthEnv CA", caKp, "CN=Seal AuthEnv KeyTrans Recipient",
            reciKp.getPublic(), KeyUsage.keyEncipherment);
        ktsKp = SealTestUtil.rsaKtsKeyPair();
        ktsCert = SealTestUtil.makeEeCert("CN=Seal AuthEnv CA", caKp, "CN=Seal AuthEnv KTS Recipient",
            ktsKp.getPublic(), KeyUsage.keyEncipherment);
        agreeKp = SealTestUtil.ecAgreeKeyPair();
        agreeCert = SealTestUtil.makeEeCert("CN=Seal AuthEnv CA", caKp, "CN=Seal AuthEnv KeyAgree Recipient",
            agreeKp.getPublic(), KeyUsage.keyAgreement);
        senderAgreeKp = SealTestUtil.ecAgreeKeyPair2();
    }

    @Test
    public void testKeyTransMinimumTagSize()
        throws Exception
    {
        byte[] message = Strings.toByteArray("Hello, world!");

        // generate AuthEnvelopedData with a 96-bit (12-octet) GCM tag - valid under RFC 5084
        AlgorithmParameters algParams = AlgorithmParameters.getInstance("GCM", BC);
        algParams.init(new AEADParameterSpec(nonce(), 96));

        OutputEncryptor enc = new JceCMSContentEncryptorBuilder(NISTObjectIdentifiers.id_aes128_GCM)
            .setProvider(BC).setAlgorithmParameters(algParams).build();

        Assert.assertEquals(12, GCMParameters.getInstance(enc.getAlgorithmIdentifier().getParameters()).getIcvLen());

        CMSAuthEnvelopedDataGenerator authGen = new CMSAuthEnvelopedDataGenerator();
        authGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));

        byte[] encoded = authGen.generate(new CMSProcessableByteArray(message), (OutputAEADEncryptor)enc).getEncoded();

        // a minimum at or below the actual tag size recovers as normal
        byte[] recData = recoverKeyTrans(encoded, new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate())
            .setProvider(BC).setMinimumTagSize(96));
        Assert.assertEquals("Hello, world!", Strings.fromByteArray(recData));

        // a minimum above the actual tag size is refused with CMSTagLengthException
        try
        {
            firstRecipient(encoded).getContent(new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate())
                .setProvider(BC).setMinimumTagSize(128));

            Assert.fail("content recovered under a tag shorter than the configured minimum");
        }
        catch (CMSTagLengthException e)
        {
            // expected
        }

        // a default (128-bit) tag satisfies a 128-bit minimum
        OutputEncryptor fullEnc = new JceCMSContentEncryptorBuilder(NISTObjectIdentifiers.id_aes128_GCM).setProvider(BC).build();
        CMSAuthEnvelopedDataGenerator fullGen = new CMSAuthEnvelopedDataGenerator();
        fullGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));
        byte[] fullEncoded = fullGen.generate(new CMSProcessableByteArray(message), (OutputAEADEncryptor)fullEnc).getEncoded();

        byte[] fullRec = recoverKeyTrans(fullEncoded, new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate())
            .setProvider(BC).setMinimumTagSize(128));
        Assert.assertEquals("Hello, world!", Strings.fromByteArray(fullRec));
    }

    @Test
    public void testMinimumTagSizeOtherRecipients()
        throws Exception
    {
        byte[] message = Strings.toByteArray("Hello, world!");
        SecretKey kek = aesKey(128);
        byte[] kekId = new byte[]{ 1, 2, 3, 4, 5 };

        // KEK recipient, downgraded 64-bit GCM tag
        byte[] encoded = generateShortTagData(NISTObjectIdentifiers.id_aes128_GCM, "GCM",
            new JceKEKRecipientInfoGenerator(kekId, kek).setProvider(BC), message);

        Assert.assertEquals("KEK recipient", "Hello, world!", Strings.fromByteArray(recoverKEK(encoded,
            new JceKEKEnvelopedRecipient(kek).setProvider(BC).setMinimumTagSize(64))));
        confirmTagSizeRefused("KEK recipient", encoded,
            new JceKEKEnvelopedRecipient(kek).setProvider(BC).setMinimumTagSize(128));

        // password recipient, downgraded 64-bit GCM tag
        encoded = generateShortTagData(NISTObjectIdentifiers.id_aes128_GCM, "GCM", passwordRecipientInfoGenerator(), message);

        confirmTagSizeRefused("password recipient", encoded,
            new JcePasswordEnvelopedRecipient(PASSWORD).setProvider(BC).setMinimumTagSize(128));

        // the same downgraded tag in EnvelopedData recovers at a matching minimum
        byte[] envEncoded = generateShortTagEnvelopedData(NISTObjectIdentifiers.id_aes128_GCM, 64,
            passwordRecipientInfoGenerator(), message);
        Assert.assertEquals("password recipient", "Hello, world!", Strings.fromByteArray(firstEnvelopedRecipient(envEncoded)
            .getContent(new JcePasswordEnvelopedRecipient(PASSWORD).setProvider(BC).setMinimumTagSize(64))));
        confirmEnvelopedTagSizeRefused("password recipient", envEncoded,
            new JcePasswordEnvelopedRecipient(PASSWORD).setProvider(BC).setMinimumTagSize(128));

        // key agreement recipient, downgraded 64-bit GCM tag
        encoded = generateShortTagData(NISTObjectIdentifiers.id_aes128_GCM, "GCM", keyAgreeRecipientInfoGenerator(), message);

        confirmTagSizeRefused("key agree recipient", encoded,
            new JceKeyAgreeEnvelopedRecipient(agreeKp.getPrivate()).setProvider(BC).setMinimumTagSize(128));

        envEncoded = generateShortTagEnvelopedData(NISTObjectIdentifiers.id_aes128_GCM, 64,
            keyAgreeRecipientInfoGenerator(), message);
        Assert.assertEquals("key agree recipient", "Hello, world!", Strings.fromByteArray(firstEnvelopedRecipient(envEncoded)
            .getContent(new JceKeyAgreeEnvelopedRecipient(agreeKp.getPrivate()).setProvider(BC).setMinimumTagSize(64))));
        confirmEnvelopedTagSizeRefused("key agree recipient", envEncoded,
            new JceKeyAgreeEnvelopedRecipient(agreeKp.getPrivate()).setProvider(BC).setMinimumTagSize(128));

        // key transport recipient, downgraded 64-bit CCM tag
        encoded = generateShortTagData(NISTObjectIdentifiers.id_aes128_CCM, "CCM",
            new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC), message);

        confirmTagSizeRefused("CCM key trans recipient", encoded,
            new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC).setMinimumTagSize(128));
    }

    @Test
    public void testHKDFMinimumTagSize()
        throws Exception
    {
        byte[] message = Strings.toByteArray("Hello, world!");
        SecretKey kek = aesKey(128);

        // RFC 9709: the content algorithm is an outer id-alg-cek-hkdf-sha256 carrying the real AES-GCM
        // AlgorithmIdentifier, here with a 96-bit tag, in its parameters - the minimum applies to the inner one.
        byte[] encoded = generateHKDFTagData(NISTObjectIdentifiers.id_aes128_GCM, "GCM", 96,
            new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC), message);

        Assert.assertEquals(CMSObjectIdentifiers.id_alg_cek_hkdf_sha256.getId(), AuthEnvelopedData.getInstance(
            new CMSAuthEnvelopedData(encoded).toASN1Structure().getContent()).getAuthEncryptedContentInfo()
            .getContentEncryptionAlgorithm().getAlgorithm().getId());

        // a minimum above the tag size of the wrapped algorithm is refused with CMSTagLengthException
        try
        {
            firstRecipient(encoded).getContent(
                new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC).setMinimumTagSize(128));

            Assert.fail("content recovered under an RFC 9709 wrapped tag shorter than the configured minimum");
        }
        catch (CMSTagLengthException e)
        {
            Assert.assertEquals("AEAD tag size 96 bits below required minimum 128 bits", e.getMessage());
        }

        // KEK recipient, RFC 9709 wrapped AES-GCM with a downgraded 64-bit tag
        encoded = generateHKDFTagData(NISTObjectIdentifiers.id_aes128_GCM, "GCM", 64,
            new JceKEKRecipientInfoGenerator(new byte[]{ 1, 2, 3, 4, 5 }, kek).setProvider(BC), message);

        confirmTagSizeRefused("HKDF KEK recipient", encoded,
            new JceKEKEnvelopedRecipient(kek).setProvider(BC).setMinimumTagSize(128));

        // key transport recipient, RFC 9709 wrapped AES-CCM with a downgraded 64-bit tag
        encoded = generateHKDFTagData(NISTObjectIdentifiers.id_aes128_CCM, "CCM", 64,
            new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC), message);

        confirmTagSizeRefused("HKDF CCM key trans recipient", encoded,
            new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC).setMinimumTagSize(128));
    }

    /*
     * The attack itself: the GCM tag is MSB_t of the full tag and the tag length lives only in the
     * unauthenticated GCMParameters, so truncating a genuine 128-bit tag to its first 4 octets and
     * re-encoding icvLen=4 yields a message a recipient with no floor still accepts as authentic.
     */
    @Test
    public void testTruncatedFourOctetTagAuthEnvelopedData()
        throws Exception
    {
        byte[] message = SealTestUtil.message(1025);

        CMSAuthEnvelopedDataGenerator authGen = new CMSAuthEnvelopedDataGenerator();
        authGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));
        byte[] genuine = authGen.generate(new CMSProcessableByteArray(message),
            (OutputAEADEncryptor)new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_GCM).setProvider(BC).build()).getEncoded();

        Assert.assertEquals(16, new CMSAuthEnvelopedData(genuine).getMac().length);

        byte[] forged = truncateAuthEnvelopedTag(genuine, 4);

        Assert.assertEquals(4, new CMSAuthEnvelopedData(forged).getMac().length);
        Assert.assertEquals(4, GCMParameters.getInstance(AuthEnvelopedData.getInstance(ContentInfo.getInstance(forged)
            .getContent()).getAuthEncryptedContentInfo().getContentEncryptionAlgorithm().getParameters()).getIcvLen());

        // without a configured minimum the 32-bit tag is accepted - the downgrade the minimum exists to stop
        Assert.assertArrayEquals(message, recoverKeyTrans(forged,
            new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC)));

        // with a 128-bit minimum the truncated tag is refused before the key is unwrapped
        try
        {
            firstRecipient(forged).getContent(
                new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC).setMinimumTagSize(128));

            Assert.fail("content recovered under a truncated 32-bit tag");
        }
        catch (CMSTagLengthException e)
        {
            Assert.assertEquals("AEAD tag size 32 bits below required minimum 128 bits", e.getMessage());
        }

        try
        {
            recoverKeyTrans(forged,
                new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC).setMinimumTagSize(96));

            Assert.fail("recipient operator created for a truncated 32-bit tag");
        }
        catch (CMSTagLengthException e)
        {
            Assert.assertEquals("AEAD tag size 32 bits below required minimum 96 bits", e.getMessage());
        }

        // the genuine 128-bit tag is unaffected by the same minimum
        Assert.assertArrayEquals(message, recoverKeyTrans(genuine,
            new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC).setMinimumTagSize(128)));
    }

    @Test
    public void testTruncatedFourOctetTagEveryRecipientType()
        throws Exception
    {
        byte[] message = SealTestUtil.message(513);
        SecretKey kek = aesKey(256);

        checkTruncatedEnveloped("key trans recipient", message,
            new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC),
            new JceKeyTransEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC),
            new JceKeyTransEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC).setMinimumTagSize(128));

        checkTruncatedEnveloped("KEK recipient", message,
            new JceKEKRecipientInfoGenerator(new byte[]{ 7, 7, 7 }, kek).setProvider(BC),
            new JceKEKEnvelopedRecipient(kek).setProvider(BC),
            new JceKEKEnvelopedRecipient(kek).setProvider(BC).setMinimumTagSize(128));

        checkTruncatedEnveloped("password recipient", message,
            passwordRecipientInfoGenerator(),
            new JcePasswordEnvelopedRecipient(PASSWORD).setProvider(BC),
            new JcePasswordEnvelopedRecipient(PASSWORD).setProvider(BC).setMinimumTagSize(128));

        checkTruncatedEnveloped("key agree recipient", message,
            keyAgreeRecipientInfoGenerator(),
            new JceKeyAgreeEnvelopedRecipient(agreeKp.getPrivate()).setProvider(BC),
            new JceKeyAgreeEnvelopedRecipient(agreeKp.getPrivate()).setProvider(BC).setMinimumTagSize(128));

        // RSA-KTS-KEM-KWS: the recipient identifier is needed to build the recipient
        byte[] ktsEncoded = generateEnvelopedData(CMSAlgorithm.AES128_GCM,
            new JceKTSKeyTransRecipientInfoGenerator(ktsCert, "AESKW", 256).setProvider(BC), message);
        KeyTransRecipientId rid = (KeyTransRecipientId)firstEnvelopedRecipient(ktsEncoded).getRID();

        checkTruncatedEnveloped("KTS key trans recipient", message,
            new JceKTSKeyTransRecipientInfoGenerator(ktsCert, "AESKW", 256).setProvider(BC),
            new JceKTSKeyTransEnvelopedRecipient(ktsKp.getPrivate(), rid).setProvider(BC),
            new JceKTSKeyTransEnvelopedRecipient(ktsKp.getPrivate(), rid).setProvider(BC).setMinimumTagSize(128));
    }

    @Test
    public void testMalformedAEADParametersFailClosed()
        throws Exception
    {
        byte[] message = Strings.toByteArray("Hello, world!");

        CMSAuthEnvelopedDataGenerator authGen = new CMSAuthEnvelopedDataGenerator();
        authGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC));
        byte[] genuine = authGen.generate(new CMSProcessableByteArray(message),
            (OutputAEADEncryptor)new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_GCM).setProvider(BC).build()).getEncoded();

        // AES-GCM named with no readable GCMParameters: no usable tag size, so a configured minimum refuses it
        byte[] forged = replaceAuthEnvelopedAlgorithm(genuine, new AlgorithmIdentifier(NISTObjectIdentifiers.id_aes128_GCM));

        try
        {
            firstRecipient(forged).getContent(
                new JceKeyTransAuthEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC).setMinimumTagSize(128));

            Assert.fail("content recovered under unreadable AEAD parameters");
        }
        catch (CMSTagLengthException e)
        {
            Assert.assertEquals("AEAD tag size 0 bits below required minimum 128 bits", e.getMessage());
        }
    }

    @Test
    public void testNonAEADContentUnaffected()
        throws Exception
    {
        byte[] message = SealTestUtil.message(300);

        // a minimum tag size is a no-op for non-AEAD content encryption
        byte[] encoded = generateEnvelopedData(CMSAlgorithm.AES128_CBC,
            new JceKeyTransRecipientInfoGenerator(reciCert).setProvider(BC), message);

        Assert.assertArrayEquals(message, firstEnvelopedRecipient(encoded).getContent(
            new JceKeyTransEnvelopedRecipient(reciKp.getPrivate()).setProvider(BC).setMinimumTagSize(128)));
    }

    private void checkTruncatedEnveloped(String label, byte[] message, RecipientInfoGenerator recipientGen,
                                         Recipient noMinimum, Recipient minimum128)
        throws Exception
    {
        byte[] genuine = generateEnvelopedData(CMSAlgorithm.AES256_GCM, recipientGen, message);
        byte[] forged = truncateEnvelopedTag(genuine, 4);

        Assert.assertEquals(label, 4, GCMParameters.getInstance(new CMSEnvelopedData(forged)
            .getContentEncryptionAlgorithm().getParameters()).getIcvLen());

        // without a configured minimum the truncated 32-bit tag is accepted
        Assert.assertArrayEquals(label, message, firstEnvelopedRecipient(forged).getContent(noMinimum));

        // with a 128-bit minimum it is refused
        try
        {
            firstEnvelopedRecipient(forged).getContent(minimum128);

            Assert.fail(label + ": content recovered under a truncated 32-bit tag");
        }
        catch (CMSTagLengthException e)
        {
            Assert.assertEquals(label, "AEAD tag size 32 bits below required minimum 128 bits", e.getMessage());
        }

        // and the genuine 128-bit tag still satisfies it
        Assert.assertArrayEquals(label, message, firstEnvelopedRecipient(genuine).getContent(minimum128));
    }

    /**
     * AuthEnvelopedData whose content-encryption algorithm is the RFC 9709 id-alg-cek-hkdf-sha256
     * wrapper around an AEAD AlgorithmIdentifier carrying the given tag size.
     * <p>
     * JceCMSContentEncryptorBuilder.setEnableSha256HKdf() cannot derive the content key against
     * bc-fips 2.1.2 (its FipsKDF HKDF calculator for AgreementKDFPRF.SHA256 fails with a
     * NullPointerException, on the decrypt side as well), so the wrapper is applied to the encoded
     * message instead. The tag-size check reads only the AlgorithmIdentifier and refuses before any
     * key unwrap or derivation.
     */
    private static byte[] generateHKDFTagData(ASN1ObjectIdentifier contentAlgorithm, String paramsName,
        int tagSizeInBits, RecipientInfoGenerator recipientGen, byte[] message)
        throws Exception
    {
        OutputEncryptor enc = shortTagEncryptor(contentAlgorithm, paramsName, tagSizeInBits);

        CMSAuthEnvelopedDataGenerator authGen = new CMSAuthEnvelopedDataGenerator();
        authGen.addRecipientInfoGenerator(recipientGen);

        byte[] encoded = authGen.generate(new CMSProcessableByteArray(message), (OutputAEADEncryptor)enc).getEncoded();

        AlgorithmIdentifier hkdfAlgId = new AlgorithmIdentifier(CMSObjectIdentifiers.id_alg_cek_hkdf_sha256,
            enc.getAlgorithmIdentifier());

        AlgorithmIdentifier contentAlgId = AlgorithmIdentifier.getInstance(hkdfAlgId.getParameters());

        Assert.assertEquals(contentAlgorithm, contentAlgId.getAlgorithm());
        Assert.assertEquals(tagSizeInBits / 8, GCMParameters.getInstance(contentAlgId.getParameters()).getIcvLen());

        return replaceAuthEnvelopedAlgorithm(encoded, hkdfAlgId);
    }

    private static OutputEncryptor shortTagEncryptor(ASN1ObjectIdentifier contentAlgorithm, String paramsName, int tagSizeInBits)
        throws Exception
    {
        AlgorithmParameters algParams = AlgorithmParameters.getInstance(paramsName, BC);
        algParams.init(new AEADParameterSpec(nonce(), tagSizeInBits));

        return new JceCMSContentEncryptorBuilder(contentAlgorithm)
            .setProvider(BC).setAlgorithmParameters(algParams).build();
    }

    private static byte[] generateShortTagData(ASN1ObjectIdentifier contentAlgorithm, String paramsName,
        RecipientInfoGenerator recipientGen, byte[] message)
        throws Exception
    {
        OutputEncryptor enc = shortTagEncryptor(contentAlgorithm, paramsName, 64);

        CMSAuthEnvelopedDataGenerator authGen = new CMSAuthEnvelopedDataGenerator();
        authGen.addRecipientInfoGenerator(recipientGen);

        return authGen.generate(new CMSProcessableByteArray(message), (OutputAEADEncryptor)enc).getEncoded();
    }

    private static byte[] generateShortTagEnvelopedData(ASN1ObjectIdentifier contentAlgorithm, int tagSizeInBits,
        RecipientInfoGenerator recipientGen, byte[] message)
        throws Exception
    {
        CMSEnvelopedDataGenerator edGen = new CMSEnvelopedDataGenerator();
        edGen.addRecipientInfoGenerator(recipientGen);

        return edGen.generate(new CMSProcessableByteArray(message),
            shortTagEncryptor(contentAlgorithm, "GCM", tagSizeInBits)).getEncoded();
    }

    private static byte[] generateEnvelopedData(ASN1ObjectIdentifier contentAlgorithm, RecipientInfoGenerator recipientGen,
        byte[] message)
        throws Exception
    {
        CMSEnvelopedDataGenerator edGen = new CMSEnvelopedDataGenerator();
        edGen.addRecipientInfoGenerator(recipientGen);

        return edGen.generate(new CMSProcessableByteArray(message),
            new JceCMSContentEncryptorBuilder(contentAlgorithm).setProvider(BC).build()).getEncoded();
    }

    /**
     * Re-encode AuthEnvelopedData with its GCM tag cut down to the first tagLen octets and the
     * GCMParameters icvLen rewritten to match.
     */
    private static byte[] truncateAuthEnvelopedTag(byte[] encoded, int tagLen)
        throws Exception
    {
        AuthEnvelopedData ad = AuthEnvelopedData.getInstance(ContentInfo.getInstance(encoded).getContent());
        EncryptedContentInfo eci = ad.getAuthEncryptedContentInfo();
        byte[] mac = ad.getMac().getOctets();

        EncryptedContentInfo forgedEci = new EncryptedContentInfo(eci.getContentType(),
            withIcvLen(eci.getContentEncryptionAlgorithm(), tagLen), eci.getEncryptedContent());

        return new ContentInfo(CMSObjectIdentifiers.authEnvelopedData, new AuthEnvelopedData(ad.getOriginatorInfo(),
            ad.getRecipientInfos(), forgedEci, ad.getAuthAttrs(), new DEROctetString(Arrays.copyOfRange(mac, 0, tagLen)),
            ad.getUnauthAttrs())).getEncoded();
    }

    private static byte[] replaceAuthEnvelopedAlgorithm(byte[] encoded, AlgorithmIdentifier contentAlgorithm)
        throws Exception
    {
        AuthEnvelopedData ad = AuthEnvelopedData.getInstance(ContentInfo.getInstance(encoded).getContent());
        EncryptedContentInfo eci = ad.getAuthEncryptedContentInfo();

        EncryptedContentInfo forgedEci = new EncryptedContentInfo(eci.getContentType(), contentAlgorithm,
            eci.getEncryptedContent());

        return new ContentInfo(CMSObjectIdentifiers.authEnvelopedData, new AuthEnvelopedData(ad.getOriginatorInfo(),
            ad.getRecipientInfos(), forgedEci, ad.getAuthAttrs(), ad.getMac(), ad.getUnauthAttrs())).getEncoded();
    }

    /**
     * Re-encode GCM EnvelopedData (tag appended to the ciphertext) with the tag cut down to its first
     * tagLen octets and the GCMParameters icvLen rewritten to match.
     */
    private static byte[] truncateEnvelopedTag(byte[] encoded, int tagLen)
        throws Exception
    {
        EnvelopedData ed = EnvelopedData.getInstance(ContentInfo.getInstance(encoded).getContent());
        EncryptedContentInfo eci = ed.getEncryptedContentInfo();
        AlgorithmIdentifier contentAlgorithm = eci.getContentEncryptionAlgorithm();
        int fullTagLen = GCMParameters.getInstance(contentAlgorithm.getParameters()).getIcvLen();
        byte[] ctAndTag = eci.getEncryptedContent().getOctets();

        EncryptedContentInfo forgedEci = new EncryptedContentInfo(eci.getContentType(),
            withIcvLen(contentAlgorithm, tagLen),
            new DEROctetString(Arrays.copyOfRange(ctAndTag, 0, ctAndTag.length - fullTagLen + tagLen)));
        ASN1Set unprotectedAttrs = ed.getUnprotectedAttrs();

        return new ContentInfo(CMSObjectIdentifiers.envelopedData, new EnvelopedData(ed.getOriginatorInfo(),
            ed.getRecipientInfos(), forgedEci, unprotectedAttrs)).getEncoded();
    }

    private static AlgorithmIdentifier withIcvLen(AlgorithmIdentifier contentAlgorithm, int tagLen)
    {
        GCMParameters params = GCMParameters.getInstance(contentAlgorithm.getParameters());

        return new AlgorithmIdentifier(contentAlgorithm.getAlgorithm(), new GCMParameters(params.getNonce(), tagLen));
    }

    /**
     * Recover AuthEnvelopedData content for the first (key transport) recipient through the
     * recipient's RecipientOperator over ciphertext||tag.
     */
    private static byte[] recoverKeyTrans(byte[] encoded, KeyTransRecipient recipient)
        throws Exception
    {
        AuthEnvelopedData ad = AuthEnvelopedData.getInstance(ContentInfo.getInstance(encoded).getContent());
        KeyTransRecipientInfo kt = KeyTransRecipientInfo.getInstance(
            RecipientInfo.getInstance(ad.getRecipientInfos().getObjectAt(0)).getInfo());

        RecipientOperator op = recipient.getRecipientOperator(kt.getKeyEncryptionAlgorithm(),
            ad.getAuthEncryptedContentInfo().getContentEncryptionAlgorithm(), kt.getEncryptedKey().getOctets());

        return readThrough(op, ad);
    }

    /**
     * Recover AuthEnvelopedData content for the first (KEK) recipient through the recipient's
     * RecipientOperator over ciphertext||tag.
     */
    private static byte[] recoverKEK(byte[] encoded, KEKRecipient recipient)
        throws Exception
    {
        AuthEnvelopedData ad = AuthEnvelopedData.getInstance(ContentInfo.getInstance(encoded).getContent());
        KEKRecipientInfo kek = KEKRecipientInfo.getInstance(
            RecipientInfo.getInstance(ad.getRecipientInfos().getObjectAt(0)).getInfo());

        RecipientOperator op = recipient.getRecipientOperator(kek.getKeyEncryptionAlgorithm(),
            ad.getAuthEncryptedContentInfo().getContentEncryptionAlgorithm(), kek.getEncryptedKey().getOctets());

        return readThrough(op, ad);
    }

    private static byte[] readThrough(RecipientOperator op, AuthEnvelopedData ad)
        throws Exception
    {
        byte[] ctAndTag = Arrays.concatenate(
            ad.getAuthEncryptedContentInfo().getEncryptedContent().getOctets(), ad.getMac().getOctets());

        return Streams.readAll(op.getInputStream(new ByteArrayInputStream(ctAndTag)));
    }

    private static RecipientInformation firstRecipient(byte[] encoded)
        throws Exception
    {
        return (RecipientInformation)new CMSAuthEnvelopedData(encoded).getRecipientInfos().getRecipients().iterator().next();
    }

    private static RecipientInformation firstEnvelopedRecipient(byte[] encoded)
        throws Exception
    {
        return (RecipientInformation)new CMSEnvelopedData(encoded).getRecipientInfos().getRecipients().iterator().next();
    }

    private static void confirmTagSizeRefused(String label, byte[] encoded, Recipient recipient)
        throws Exception
    {
        try
        {
            firstRecipient(encoded).getContent(recipient);

            Assert.fail(label + ": content recovered under a tag shorter than the configured minimum");
        }
        catch (CMSTagLengthException e)
        {
            Assert.assertTrue(label + ": unexpected message " + e.getMessage(), e.getMessage().indexOf("64 bits") >= 0);
        }
    }

    private static void confirmEnvelopedTagSizeRefused(String label, byte[] encoded, Recipient recipient)
        throws Exception
    {
        try
        {
            firstEnvelopedRecipient(encoded).getContent(recipient);

            Assert.fail(label + ": content recovered under a tag shorter than the configured minimum");
        }
        catch (CMSTagLengthException e)
        {
            Assert.assertTrue(label + ": unexpected message " + e.getMessage(), e.getMessage().indexOf("64 bits") >= 0);
        }
    }

    private static RecipientInfoGenerator passwordRecipientInfoGenerator()
    {
        byte[] salt = new byte[20];
        random.nextBytes(salt);

        return new JcePasswordRecipientInfoGenerator(CMSAlgorithm.AES128_CBC, PASSWORD)
            .setProvider(BC)
            .setPRF(PasswordRecipient.PRF.HMacSHA256)
            .setSaltAndIterationCount(salt, 2048);
    }

    private static RecipientInfoGenerator keyAgreeRecipientInfoGenerator()
        throws Exception
    {
        return new JceKeyAgreeRecipientInfoGenerator(CMSAlgorithm.ECDH_SHA256KDF,
            senderAgreeKp.getPrivate(), senderAgreeKp.getPublic(), CMSAlgorithm.AES128_WRAP)
            .addRecipient(agreeCert).setProvider(BC);
    }

    private static SecretKey aesKey(int bits)
        throws Exception
    {
        KeyGenerator kGen = KeyGenerator.getInstance("AES", BC);
        kGen.init(bits);
        return kGen.generateKey();
    }

    private static byte[] nonce()
    {
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        return nonce;
    }
}

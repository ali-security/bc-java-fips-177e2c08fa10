package org.bouncycastle.operator.test;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Date;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeaderBuilder;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessageBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.ContentVerifier;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.RuntimeOperatorException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.test.SealTestUtil;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Regression tests for CVE-2026-5588: the legacy id_alg_composite ContentVerifier in
 * JcaContentVerifierProviderBuilder accepted composite signatures that did not carry a
 * verifying component for every component algorithm (an empty signature sequence, a
 * signature stripped of components, or one whose only components were never checked).
 */
public class SealCompositeVerifierTest
{
    private static final String BC = SealTestUtil.BC;

    private static final AlgorithmIdentifier ECDSA_SHA256 = new AlgorithmIdentifier(
        X9ObjectIdentifiers.ecdsa_with_SHA256);
    private static final AlgorithmIdentifier RSA_SHA256 = new AlgorithmIdentifier(
        PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);

    private static final GeneralName SENDER = new GeneralName(new X500Name("CN=attacker"));
    private static final GeneralName RECIP = new GeneralName(new X500Name("CN=victim"));

    private static KeyPair ecKp;
    private static KeyPair rsaKp;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        ecKp = SealTestUtil.ecSignKeyPair();
        rsaKp = SealTestUtil.rsaSignKeyPair();
    }

    private static AlgorithmIdentifier compositeAlgId(AlgorithmIdentifier[] components)
    {
        return new AlgorithmIdentifier(MiscObjectIdentifiers.id_alg_composite, new DERSequence(components));
    }

    private static PKIBody confirmBody()
    {
        return new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE);
    }

    /**
     * Build a CMP message whose protection algorithm is the given composite algorithm and whose
     * protection is an arbitrary attacker supplied value - no private key involved.
     */
    private static ProtectedPKIMessage forgeMessage(AlgorithmIdentifier protectionAlg, byte[] protection)
        throws Exception
    {
        PKIHeaderBuilder fh = new PKIHeaderBuilder(2, SENDER, RECIP);
        fh.setProtectionAlg(protectionAlg);

        PKIMessage forged = new PKIMessage(fh.build(), confirmBody(), new DERBitString(protection));

        return new ProtectedPKIMessage(new GeneralPKIMessage(forged));
    }

    private static byte[] emptySignatureSequence()
        throws Exception
    {
        // Signature bytes: an empty DER SEQUENCE. Two bytes. No key needed.
        return new DERSequence().getEncoded();
    }

    private static boolean verifyDirect(ContentVerifierProvider provider, AlgorithmIdentifier algId,
                                        byte[] data, byte[] signature)
        throws Exception
    {
        ContentVerifier cv = provider.get(algId);
        OutputStream sOut = cv.getOutputStream();
        sOut.write(data);
        sOut.close();

        return cv.verify(signature);
    }

    @Test
    public void testForgedComposite()
        throws Exception
    {
        // a trusted RSA key (stand-in for a CA / server key)
        PublicKey trustedKey = rsaKp.getPublic();
        ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder().setProvider(BC).build(trustedKey);

        // NORMAL: legitimately signed with the private key
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(rsaKp.getPrivate());
        ProtectedPKIMessage legit = new ProtectedPKIMessageBuilder(SENDER, RECIP)
            .setMessageTime(new Date())
            .setBody(confirmBody())
            .build(signer);

        Assert.assertTrue(legit.verify(verifier));

        // protectionAlg.algorithm  = 1.3.6.1.4.1.18227.2.1 (id_alg_composite)
        // protectionAlg.parameters = SEQUENCE { AlgId(sha256WithRSA, NULL) }
        //   -> createCompositeVerifier builds sigs[] = { one real Signature }
        //      so the "no matching signature found" guard passes
        // protection               = BIT STRING wrapping 30 00 (empty SEQ)
        //   -> sigSeq.size()==0 -> loop body never runs -> verify() returned true
        ProtectedPKIMessage forgedPM = forgeMessage(
            compositeAlgId(new AlgorithmIdentifier[]{ RSA_SHA256 }), emptySignatureSequence());

        Assert.assertFalse(forgedPM.verify(verifier));
    }

    @Test
    public void testComposite()
        throws Exception
    {
        // a trusted composite key (BC FIPS has no MLDSA44-RSA2048 composite key pair generator,
        // so a legacy EC + RSA CompositePublicKey stands in for it)
        PublicKey trustedKey = new CompositePublicKey(ecKp.getPublic(), rsaKp.getPublic());
        ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder().setProvider(BC).build(trustedKey);

        AlgorithmIdentifier compositeAlg = compositeAlgId(new AlgorithmIdentifier[]{ ECDSA_SHA256, RSA_SHA256 });

        // NORMAL: legitimately signed with both private keys
        ContentSigner signer = new CompositeSigner(compositeAlg,
            new String[]{ "SHA256withECDSA", "SHA256withRSA" },
            new PrivateKey[]{ ecKp.getPrivate(), rsaKp.getPrivate() });
        ProtectedPKIMessage legit = new ProtectedPKIMessageBuilder(SENDER, RECIP)
            .setMessageTime(new Date())
            .setBody(confirmBody())
            .build(signer);

        Assert.assertTrue(legit.verify(verifier));

        // forged: same composite algorithm, empty signature sequence
        ProtectedPKIMessage forgedPM = forgeMessage(compositeAlg, emptySignatureSequence());

        Assert.assertFalse(forgedPM.verify(verifier));
    }

    @Test
    public void testForgedCompositeWithUncheckableComponent()
        throws Exception
    {
        // a trusted RSA key: the ML-DSA-44 component cannot be checked with it (sigs[0] == null),
        // only the RSA component can.
        PublicKey trustedKey = rsaKp.getPublic();
        ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder().setProvider(BC).build(trustedKey);

        AlgorithmIdentifier innerAlg1 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_44, DERNull.INSTANCE);
        AlgorithmIdentifier compositeAlg = compositeAlgId(new AlgorithmIdentifier[]{ innerAlg1, RSA_SHA256 });

        // empty signature sequence
        Assert.assertFalse(forgeMessage(compositeAlg, emptySignatureSequence()).verify(verifier));

        // a signature carrying only the uncheckable component: nothing would be verified at all
        byte[] junkOnly = new DERSequence(new DERBitString(new byte[64])).getEncoded(ASN1Encoding.DER);

        Assert.assertFalse(forgeMessage(compositeAlg, junkOnly).verify(verifier));
    }

    @Test
    public void testCompositeSignatureStripping()
        throws Exception
    {
        // the legacy id_alg_composite ContentVerifier accepted a composite signature truncated to
        // a single verifiable component. A composite signature MUST carry every component.

        // component 0 = ECDSA, component 1 = RSA
        AlgorithmIdentifier compositeAlg = compositeAlgId(new AlgorithmIdentifier[]{ ECDSA_SHA256, RSA_SHA256 });
        CompositePublicKey compPub = new CompositePublicKey(ecKp.getPublic(), rsaKp.getPublic());

        ContentSigner sigGen = new CompositeSigner(compositeAlg,
            new String[]{ "SHA256withECDSA", "SHA256withRSA" },
            new PrivateKey[]{ ecKp.getPrivate(), rsaKp.getPrivate() });

        X500Name name = new X500Name("CN=Composite Strip Test");
        X509CertificateHolder certHldr = new JcaX509v3CertificateBuilder(
            name, BigInteger.valueOf(1),
            new Date(System.currentTimeMillis() - 50000), new Date(System.currentTimeMillis() + 50000),
            name, compPub).build(sigGen);

        ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder().setProvider(BC).build(compPub);

        // the genuine 2-of-2 composite signature verifies
        Assert.assertTrue("genuine composite signature should verify", certHldr.isSignatureValid(verifier));

        AlgorithmIdentifier sigAlgId = certHldr.getSignatureAlgorithm();
        byte[] tbs = certHldr.toASN1Structure().getTBSCertificate().getEncoded(ASN1Encoding.DER);
        ASN1Sequence sigSeq = ASN1Sequence.getInstance(certHldr.getSignature());
        Assert.assertEquals("expected a two-component composite signature", 2, sigSeq.size());

        Assert.assertTrue(verifyDirect(verifier, sigAlgId, tbs, certHldr.getSignature()));

        // strip the RSA component, leaving only the (genuine) ECDSA component
        byte[] strippedSig = new DERSequence(sigSeq.getObjectAt(0)).getEncoded(ASN1Encoding.DER);

        Assert.assertFalse("composite signature stripped of a component must not verify",
            verifyDirect(verifier, sigAlgId, tbs, strippedSig));

        // and with all components stripped
        Assert.assertFalse("empty composite signature must not verify",
            verifyDirect(verifier, sigAlgId, tbs, emptySignatureSequence()));
    }

    @Test
    public void testCompositeSignatureStrippingNonCompositeKey()
        throws Exception
    {
        // verifying with just the RSA key: the ECDSA component cannot be checked, the RSA one can.
        AlgorithmIdentifier compositeAlg = compositeAlgId(new AlgorithmIdentifier[]{ ECDSA_SHA256, RSA_SHA256 });
        ContentSigner sigGen = new CompositeSigner(compositeAlg,
            new String[]{ "SHA256withECDSA", "SHA256withRSA" },
            new PrivateKey[]{ ecKp.getPrivate(), rsaKp.getPrivate() });

        byte[] data = SealTestUtil.message(512);
        OutputStream sOut = sigGen.getOutputStream();
        sOut.write(data);
        sOut.close();
        byte[] genuine = sigGen.getSignature();

        ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder().setProvider(BC).build(rsaKp.getPublic());

        Assert.assertTrue(verifyDirect(verifier, compositeAlg, data, genuine));

        // keep only the ECDSA component, which the RSA key never checks
        ASN1Sequence sigSeq = ASN1Sequence.getInstance(genuine);
        byte[] strippedSig = new DERSequence(sigSeq.getObjectAt(0)).getEncoded(ASN1Encoding.DER);

        Assert.assertFalse(verifyDirect(verifier, compositeAlg, data, strippedSig));
    }

    @Test
    public void testCompositeSignatureExtraComponent()
        throws Exception
    {
        AlgorithmIdentifier compositeAlg = compositeAlgId(new AlgorithmIdentifier[]{ ECDSA_SHA256, RSA_SHA256 });
        CompositePublicKey compPub = new CompositePublicKey(ecKp.getPublic(), rsaKp.getPublic());
        ContentSigner sigGen = new CompositeSigner(compositeAlg,
            new String[]{ "SHA256withECDSA", "SHA256withRSA" },
            new PrivateKey[]{ ecKp.getPrivate(), rsaKp.getPrivate() });

        byte[] data = SealTestUtil.message(512);
        OutputStream sOut = sigGen.getOutputStream();
        sOut.write(data);
        sOut.close();
        byte[] genuine = sigGen.getSignature();

        ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder().setProvider(BC).build(compPub);

        Assert.assertTrue(verifyDirect(verifier, compositeAlg, data, genuine));

        // append a component that has no matching component key
        ASN1Sequence sigSeq = ASN1Sequence.getInstance(genuine);
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(sigSeq.getObjectAt(0));
        v.add(sigSeq.getObjectAt(1));
        v.add(new DERBitString(new byte[32]));
        byte[] extendedSig = new DERSequence(v).getEncoded(ASN1Encoding.DER);

        Assert.assertFalse("composite signature with an added component must not verify",
            verifyDirect(verifier, compositeAlg, data, extendedSig));
    }

    /**
     * Test-only legacy id_alg_composite signer: one signature per component algorithm/key, encoded
     * as a SEQUENCE of BIT STRINGs.
     */
    private static class CompositeSigner
        implements ContentSigner
    {
        private final AlgorithmIdentifier algId;
        private final String[] sigNames;
        private final PrivateKey[] keys;
        private final ByteArrayOutputStream bOut = new ByteArrayOutputStream();

        CompositeSigner(AlgorithmIdentifier algId, String[] sigNames, PrivateKey[] keys)
        {
            this.algId = algId;
            this.sigNames = sigNames;
            this.keys = keys;
        }

        public AlgorithmIdentifier getAlgorithmIdentifier()
        {
            return algId;
        }

        public OutputStream getOutputStream()
        {
            return bOut;
        }

        public byte[] getSignature()
        {
            try
            {
                byte[] data = bOut.toByteArray();
                ASN1EncodableVector v = new ASN1EncodableVector();
                for (int i = 0; i != keys.length; i++)
                {
                    Signature sig = Signature.getInstance(sigNames[i], BC);
                    sig.initSign(keys[i]);
                    sig.update(data);
                    v.add(new DERBitString(sig.sign()));
                }

                return new DERSequence(v).getEncoded(ASN1Encoding.DER);
            }
            catch (Exception e)
            {
                throw new RuntimeOperatorException("exception creating composite signature: " + e.getMessage(), e);
            }
        }
    }
}

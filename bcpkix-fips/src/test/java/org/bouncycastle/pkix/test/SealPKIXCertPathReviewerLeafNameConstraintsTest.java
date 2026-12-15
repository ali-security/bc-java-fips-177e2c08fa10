package org.bouncycastle.pkix.test;

import java.io.InputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CRL;
import java.security.cert.CRLException;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateFactorySpi;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer;
import org.bouncycastle.pkix.util.ErrorBundle;
import org.bouncycastle.test.SealTestUtil;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Regression tests for CVE-2026-71889: org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer did not
 * apply X.509 name constraints to the end-entity certificate.
 * <p>
 * RFC 5280 sec. 6.1.3 (b) and (c) apply the accumulated name constraints to every certificate in the
 * path, the target certificate included - the self-issued exemption in sec. 4.2.1.10 is waived for the
 * final certificate, and sec. 6.1.5 (wrap-up) does not revisit name constraints. checkNameConstraints()
 * drove the check from a loop bound of index &gt; 0, which is the bound the CA-only steps want; index 0
 * is the end-entity certificate under the standard CertPath ordering, so a leaf whose subject or SAN
 * violated its issuing CA's constraints reviewed as valid with no errors at all, while
 * CertPathValidator("PKIX") rejected the identical chain.
 * <p>
 * PKIXCertPathReviewer.init() rebuilds a multi-certificate path with
 * CertificateFactory.getInstance("X.509", "BC"). Only the BCFIPS provider is on this module's test
 * classpath, so for the duration of these tests a test-local provider named "BC" exposes the BCFIPS
 * X.509 CertificateFactory under that name. The reviewer's name constraint errors are raised through
 * CertPathReviewerException, which resolves its message from CertPathReviewerMessages; this distribution
 * does not ship that bundle, so a test-only copy (src/test/resources) carries the entries involved.
 */
public class SealPKIXCertPathReviewerLeafNameConstraintsTest
{
    private static final String BC_ALIAS = "BC";

    private static final X500Name ROOT_DN = new X500Name("CN=NC Test Root CA");
    private static final X500Name INT_DN = new X500Name("CN=NC Constrained Intermediate CA");

    private static boolean aliasInstalled;

    private static KeyPair rootKp;
    private static KeyPair intKp;
    private static X509Certificate rootCert;

    @BeforeClass
    public static void setUp()
        throws Exception
    {
        SealTestUtil.installProvider();
        if (Security.getProvider(BC_ALIAS) == null)
        {
            Security.addProvider(new BcAliasProvider());
            aliasInstalled = true;
        }

        rootKp = SealTestUtil.ecSignKeyPair();
        intKp = SealTestUtil.ecSignKeyPair2();
        rootCert = SealTestUtil.makeSelfSignedCa(ROOT_DN.toString(), rootKp);
    }

    @AfterClass
    public static void tearDown()
    {
        if (aliasInstalled)
        {
            Security.removeProvider(BC_ALIAS);
            aliasInstalled = false;
        }
    }

    // --- reference: testNameConstraintsAppliedToLeaf ---------------------------------------------

    @Test
    public void testNameConstraintsAppliedToLeaf()
        throws Exception
    {
        X509Certificate intCert = generateConstrainedCA(permittedDns("partner-a.example.com"));

        // a leaf the constrained CA was never authorised to vouch for
        CertPath badPath = generatePath(intCert, new X500Name("CN=attacker.evil.com"), "attacker.evil.com");

        // ground truth: the trust-deciding validator rejects it
        assertValidatorRejects(badPath);

        PKIXCertPathReviewer reviewer = new PKIXCertPathReviewer();
        reviewer.init(badPath, params());
        Assert.assertFalse("pkix reviewer accepted a name-constraint-violating leaf", reviewer.isValidCertPath());
        Assert.assertTrue("pkix reviewer did not report the violation against the leaf: " + errorIds(reviewer),
            hasNotification(reviewer.getErrors(0), "CertPathReviewer.notPermittedEmail"));

        // compatibility control: a leaf inside the permitted subtree still reviews as valid
        CertPath goodPath = generatePath(intCert, new X500Name("CN=host.partner-a.example.com"),
            "host.partner-a.example.com");

        CertPathValidator.getInstance("PKIX", SealTestUtil.BC).validate(goodPath, params());

        PKIXCertPathReviewer okReviewer = new PKIXCertPathReviewer();
        okReviewer.init(goodPath, params());
        Assert.assertTrue("pkix reviewer rejected a compliant leaf: " + errorIds(okReviewer),
            okReviewer.isValidCertPath());
    }

    // --- additional vectors for this version -----------------------------------------------------

    @Test
    public void testExcludedSubtreeAppliedToLeafSubjectAltName()
        throws Exception
    {
        X509Certificate intCert = generateConstrainedCA(new NameConstraints(null,
            new GeneralSubtree[]{ new GeneralSubtree(new GeneralName(GeneralName.dNSName, "evil.com")) }));

        CertPath badPath = generatePath(intCert, new X500Name("CN=attacker.evil.com"), "attacker.evil.com");
        assertValidatorRejects(badPath);
        assertLeafRejected(badPath, "CertPathReviewer.notPermittedEmail");

        CertPath goodPath = generatePath(intCert, new X500Name("CN=host.partner-a.example.com"),
            "host.partner-a.example.com");
        assertAccepted(goodPath);
    }

    @Test
    public void testPermittedDirectoryNameAppliedToLeafSubject()
        throws Exception
    {
        X509Certificate intCert = generateConstrainedCA(new NameConstraints(
            new GeneralSubtree[]{ new GeneralSubtree(new GeneralName(new X500Name("C=US, O=Partner A"))) }, null));

        CertPath badPath = generatePath(intCert, new X500Name("C=US, O=Evil Corp, CN=attacker"), null);
        assertValidatorRejects(badPath);
        assertLeafRejected(badPath, "CertPathReviewer.notPermittedDN");

        CertPath goodPath = generatePath(intCert, new X500Name("C=US, O=Partner A, CN=host"), null);
        assertAccepted(goodPath);
    }

    @Test
    public void testExcludedDirectoryNameAppliedToLeafSubject()
        throws Exception
    {
        X509Certificate intCert = generateConstrainedCA(new NameConstraints(null,
            new GeneralSubtree[]{ new GeneralSubtree(new GeneralName(new X500Name("C=US, O=Evil Corp"))) }));

        CertPath badPath = generatePath(intCert, new X500Name("C=US, O=Evil Corp, CN=attacker"), null);
        assertValidatorRejects(badPath);
        assertLeafRejected(badPath, "CertPathReviewer.excludedDN");

        CertPath goodPath = generatePath(intCert, new X500Name("C=US, O=Partner A, CN=host"), null);
        assertAccepted(goodPath);
    }

    /**
     * The sec. 4.2.1.10 self-issued exemption covers intermediate certificates only: a self-issued
     * target certificate (subject equal to its issuer's subject) must still be checked.
     */
    @Test
    public void testSelfIssuedLeafNotExempt()
        throws Exception
    {
        X509Certificate intCert = generateConstrainedCA(permittedDns("partner-a.example.com"));

        CertPath badPath = generatePath(intCert, INT_DN, "attacker.evil.com");
        assertValidatorRejects(badPath);
        assertLeafRejected(badPath, "CertPathReviewer.notPermittedEmail");
    }

    /**
     * Sec. 6.1.4 (g) runs only where a next certificate exists: the target certificate's own
     * NameConstraints extension is never processed, so an unparseable one on a compliant leaf
     * produces no error.
     */
    @Test
    public void testLeafNameConstraintsExtensionNotProcessed()
        throws Exception
    {
        X509Certificate intCert = generateConstrainedCA(permittedDns("partner-a.example.com"));

        KeyPair leafKp = SealTestUtil.generateEc();
        X509v3CertificateBuilder builder = leafBuilder(intCert, new X500Name("CN=host.partner-a.example.com"),
            "host.partner-a.example.com", leafKp);
        // a truncated SEQUENCE: not decodable as a NameConstraints value
        builder.addExtension(Extension.nameConstraints, false, new byte[]{ 0x30, 0x05, 0x02 });

        CertPath path = toPath(SealTestUtil.toCert(builder.build(SealTestUtil.signer(intKp.getPrivate()))), intCert);

        PKIXCertPathReviewer reviewer = new PKIXCertPathReviewer();
        reviewer.init(path, params());
        Assert.assertTrue("leaf's own NameConstraints extension must not be processed: " + errorIds(reviewer),
            reviewer.isValidCertPath());
    }

    // --- helpers ---------------------------------------------------------------------------------

    private static NameConstraints permittedDns(String permittedDns)
    {
        return new NameConstraints(
            new GeneralSubtree[]{ new GeneralSubtree(new GeneralName(GeneralName.dNSName, permittedDns)) }, null);
    }

    private static PKIXParameters params()
        throws Exception
    {
        Set trust = new HashSet();
        trust.add(new TrustAnchor(rootCert, null));

        PKIXParameters param = new PKIXParameters(trust);
        param.setRevocationEnabled(false);
        return param;
    }

    private static void assertValidatorRejects(CertPath path)
        throws Exception
    {
        try
        {
            CertPathValidator.getInstance("PKIX", SealTestUtil.BC).validate(path, params());
            Assert.fail("CertPathValidator accepted a name-constraint-violating leaf");
        }
        catch (CertPathValidatorException e)
        {
            // expected
        }
    }

    private static void assertLeafRejected(CertPath path, String expectedId)
        throws Exception
    {
        PKIXCertPathReviewer reviewer = new PKIXCertPathReviewer();
        reviewer.init(path, params());
        Assert.assertFalse("pkix reviewer accepted a name-constraint-violating leaf", reviewer.isValidCertPath());
        Assert.assertTrue("pkix reviewer did not report " + expectedId + " against the leaf: " + errorIds(reviewer),
            hasNotification(reviewer.getErrors(0), expectedId));
    }

    private static void assertAccepted(CertPath path)
        throws Exception
    {
        CertPathValidator.getInstance("PKIX", SealTestUtil.BC).validate(path, params());

        PKIXCertPathReviewer reviewer = new PKIXCertPathReviewer();
        reviewer.init(path, params());
        Assert.assertTrue("pkix reviewer rejected a compliant leaf: " + errorIds(reviewer),
            reviewer.isValidCertPath());
    }

    private static X509Certificate generateConstrainedCA(NameConstraints nc)
        throws Exception
    {
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
            X500Name.getInstance(rootCert.getSubjectX500Principal().getEncoded()),
            BigInteger.valueOf(System.nanoTime()), SealTestUtil.daysFromNow(-1),
            SealTestUtil.daysFromNow(365), INT_DN, intKp.getPublic());
        // the reviewer's path-length check needs an explicit pathLenConstraint on a CA in the path
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        builder.addExtension(Extension.nameConstraints, true, nc);
        return SealTestUtil.toCert(builder.build(SealTestUtil.signer(rootKp.getPrivate())));
    }

    private static X509v3CertificateBuilder leafBuilder(X509Certificate issuerCert, X500Name subject,
                                                        String leafDns, KeyPair leafKp)
        throws Exception
    {
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
            X500Name.getInstance(issuerCert.getSubjectX500Principal().getEncoded()),
            BigInteger.valueOf(System.nanoTime()), SealTestUtil.daysFromNow(-1),
            SealTestUtil.daysFromNow(180), subject, leafKp.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        if (leafDns != null)
        {
            builder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, leafDns)));
        }
        return builder;
    }

    private static CertPath generatePath(X509Certificate issuerCert, X500Name subject, String leafDns)
        throws Exception
    {
        KeyPair leafKp = SealTestUtil.generateEc();
        X509v3CertificateBuilder builder = leafBuilder(issuerCert, subject, leafDns, leafKp);
        X509Certificate leafCert = SealTestUtil.toCert(builder.build(SealTestUtil.signer(intKp.getPrivate())));

        return toPath(leafCert, issuerCert);
    }

    private static CertPath toPath(X509Certificate leafCert, X509Certificate issuerCert)
        throws Exception
    {
        List chain = new ArrayList();
        chain.add(leafCert);
        chain.add(issuerCert);

        return CertificateFactory.getInstance("X.509", SealTestUtil.BC).generateCertPath(chain);
    }

    private static String errorIds(PKIXCertPathReviewer reviewer)
    {
        StringBuffer sb = new StringBuffer();
        List[] errors = reviewer.getErrors();
        for (int i = 0; i != errors.length; i++)
        {
            for (int j = 0; j != errors[i].size(); j++)
            {
                sb.append('[').append(i - 1).append("] ").append(((ErrorBundle)errors[i].get(j)).getId()).append(' ');
            }
        }
        return sb.toString();
    }

    private static boolean hasNotification(List notifications, String id)
    {
        for (int i = 0; i != notifications.size(); i++)
        {
            if (id.equals(((ErrorBundle)notifications.get(i)).getId()))
            {
                return true;
            }
        }
        return false;
    }

    /**
     * Test-only provider exposing the BCFIPS X.509 CertificateFactory under the provider name
     * PKIXCertPathReviewer.init() hard-codes.
     */
    private static final class BcAliasProvider
        extends Provider
    {
        BcAliasProvider()
        {
            super(BC_ALIAS, 1.0, "test-only alias for the BCFIPS X.509 CertificateFactory");
            put("CertificateFactory.X.509", BcFipsCertificateFactorySpi.class.getName());
        }
    }

    public static final class BcFipsCertificateFactorySpi
        extends CertificateFactorySpi
    {
        private final CertificateFactory delegate;

        public BcFipsCertificateFactorySpi()
        {
            try
            {
                delegate = CertificateFactory.getInstance("X.509", SealTestUtil.BC);
            }
            catch (Exception e)
            {
                throw new IllegalStateException("unable to create BCFIPS CertificateFactory: " + e.getMessage(), e);
            }
        }

        public Certificate engineGenerateCertificate(InputStream inStream)
            throws CertificateException
        {
            return delegate.generateCertificate(inStream);
        }

        public Collection<? extends Certificate> engineGenerateCertificates(InputStream inStream)
            throws CertificateException
        {
            return delegate.generateCertificates(inStream);
        }

        public CRL engineGenerateCRL(InputStream inStream)
            throws CRLException
        {
            return delegate.generateCRL(inStream);
        }

        public Collection<? extends CRL> engineGenerateCRLs(InputStream inStream)
            throws CRLException
        {
            return delegate.generateCRLs(inStream);
        }

        public CertPath engineGenerateCertPath(InputStream inStream)
            throws CertificateException
        {
            return delegate.generateCertPath(inStream);
        }

        public CertPath engineGenerateCertPath(InputStream inStream, String encoding)
            throws CertificateException
        {
            return delegate.generateCertPath(inStream, encoding);
        }

        public CertPath engineGenerateCertPath(List<? extends Certificate> certificates)
            throws CertificateException
        {
            return delegate.generateCertPath(certificates);
        }

        public Iterator<String> engineGetCertPathEncodings()
        {
            return delegate.getCertPathEncodings();
        }
    }
}

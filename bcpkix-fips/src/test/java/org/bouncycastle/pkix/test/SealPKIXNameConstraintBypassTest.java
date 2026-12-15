package org.bouncycastle.pkix.test;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.RFC4519Style;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.pkix.PKIXNameConstraintValidator;
import org.bouncycastle.pkix.PKIXNameConstraintValidatorException;
import org.junit.Assert;
import org.junit.Test;

/**
 * Regression tests for CVE-2026-8763: X.509 name-constraint bypasses in the PKIX name-constraint
 * validator (org.bouncycastle.pkix.PKIXNameConstraintValidator, used by
 * org.bouncycastle.pkix.jcajce.PKIXCertPathReviewer), by which a compromised or mis-issuing
 * name-constrained intermediate CA could escape its constraints:
 * <ul>
 * <li>directoryName matching searched for the constraint's first RDN at an arbitrary offset in the
 * subject, so RDNs prepended ahead of the permitted sequence still satisfied a permitted subtree;</li>
 * <li>rfc822Name, uniformResourceIdentifier (and, in this version, dNSName) host comparisons did not
 * canonicalise the RFC 1034 root-label trailing dot, so "ceo@bank.com." /
 * "https://competitor.example./" / "bank.com." escaped an excluded subtree;</li>
 * <li>a tested host carrying an empty label (a doubled dot, a leading dot, a second trailing dot) was
 * not refused, so it could escape an excluded subtree.</li>
 * </ul>
 */
public class SealPKIXNameConstraintBypassTest
{
    // --- helpers -------------------------------------------------------------------------------

    private static GeneralName dnsName(String name)
    {
        return new GeneralName(GeneralName.dNSName, name);
    }

    private static GeneralName emailName(String name)
    {
        return new GeneralName(GeneralName.rfc822Name, name);
    }

    private static GeneralName uriName(String name)
    {
        return new GeneralName(GeneralName.uniformResourceIdentifier, name);
    }

    private static GeneralName directoryName(String name)
    {
        return new GeneralName(GeneralName.directoryName, new X500Name(RFC4519Style.INSTANCE, name));
    }

    /**
     * Return true if <code>name</code> is refused by a validator carrying <code>constraint</code> as
     * its only excluded subtree.
     */
    private static boolean isExcluded(GeneralName constraint, GeneralName name)
    {
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.addExcludedSubtree(new GeneralSubtree(constraint));

        try
        {
            validator.checkExcluded(name);
            return false;
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            return true;
        }
    }

    /**
     * Return true if <code>name</code> is accepted by a validator carrying <code>constraint</code> as
     * its only permitted subtree.
     */
    private static boolean isPermitted(GeneralName constraint, GeneralName name)
    {
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.intersectPermittedSubtree(new GeneralSubtree(constraint));

        try
        {
            validator.checkPermitted(name);
            return true;
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            return false;
        }
    }

    // --- reference: testNameConstraintBypasses ---------------------------------------------------

    @Test
    public void testTrailingDotEmailExcluded()
    {
        // An RFC 1034 root-label trailing dot must not let a host escape an excluded rfc822Name
        // subtree, matching the dNSName canonicalisation.
        PKIXNameConstraintValidator emailV = new PKIXNameConstraintValidator();
        emailV.addExcludedSubtree(new GeneralSubtree(new GeneralName(GeneralName.rfc822Name, "bank.com")));
        try
        {
            emailV.checkExcluded(new GeneralName(GeneralName.rfc822Name, "ceo@bank.com."));
            Assert.fail("trailing-dot email must be caught by the excluded bank.com subtree");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            // expected
        }
    }

    @Test
    public void testTrailingDotUriExcluded()
    {
        // An RFC 1034 root-label trailing dot must not let a host escape an excluded URI subtree.
        PKIXNameConstraintValidator uriV = new PKIXNameConstraintValidator();
        uriV.addExcludedSubtree(new GeneralSubtree(new GeneralName(GeneralName.uniformResourceIdentifier, "competitor.example")));
        try
        {
            uriV.checkExcluded(new GeneralName(GeneralName.uniformResourceIdentifier, "https://competitor.example./"));
            Assert.fail("trailing-dot URI host must be caught by the excluded competitor.example subtree");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            // expected
        }
    }

    @Test
    public void testTrailingDotBypass()
    {
        Assert.assertTrue("trailing-dot mail host must be caught by the excluded bank.com subtree",
            isExcluded(emailName("bank.com"), emailName("ceo@bank.com.")));
        Assert.assertTrue("trailing-dot URI host must be caught by the excluded competitor.example subtree",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example./")));
    }

    @Test
    public void testDirectoryNameMustBeInitialPrefix()
    {
        // A directoryName permitted constraint must match as an INITIAL PREFIX of the subject
        // (RFC 5280 4.2.1.10), not as a subsequence at an arbitrary offset. Prepending an RDN ahead
        // of the permitted sequence must not satisfy the constraint.
        GeneralName permittedDN = directoryName("ou=permittedSubtree1, o=Test Certificates 2011, c=US");
        GeneralName prefixSubject = directoryName(
            "cn=Valid DN nameConstraints EE Certificate Test1, ou=permittedSubtree1, o=Test Certificates 2011, c=US");
        GeneralName prependedSubject = directoryName(
            "cn=Valid DN nameConstraints EE Certificate Test1, ou=permittedSubtree1, o=Test Certificates 2011, c=US, o=Injected");

        Assert.assertTrue("prefix subject must be permitted", isPermitted(permittedDN, prefixSubject));
        Assert.assertTrue("subject with an RDN prepended before the permitted sequence must NOT be permitted",
            !isPermitted(permittedDN, prependedSubject));
    }

    // --- reference: testEmptyLabelRefused --------------------------------------------------------

    /**
     * Only the single root-label dot of RFC 1034 sec. 3.1 is canonicalized away. A host carrying any
     * other empty label - a second trailing dot, a doubled dot, a leading dot - is not a name
     * RFC 5280 sec. 4.2.1.6 admits, and stripping the extra dots would decide on the caller's behalf
     * that "example.com.." names example.com. It is refused instead, in both directions, so it can
     * neither escape an excluded subtree nor be admitted by a permitted one.
     */
    @Test
    public void testEmptyLabelRefused()
    {
        // dNSName: every shape of empty label is refused, whichever domain the name appears to carry.
        Assert.assertTrue("two trailing dots must be refused",
            isExcluded(dnsName("example.com"), dnsName("example.com..")));
        Assert.assertTrue("three trailing dots must be refused",
            isExcluded(dnsName("example.com"), dnsName("example.com...")));
        Assert.assertTrue("a doubled inner dot must be refused",
            isExcluded(dnsName("example.com"), dnsName("foo..example.com")));
        Assert.assertTrue("a leading dot must be refused",
            isExcluded(dnsName("example.com"), dnsName(".example.com")));
        Assert.assertTrue("a sibling domain with an empty label must be refused too",
            isExcluded(dnsName("example.com"), dnsName("notexample.com..")));

        // the permitted direction refuses it as well, so canonicalizing has not admitted anything new.
        Assert.assertTrue("an empty label must not be permitted",
            !isPermitted(dnsName("example.com"), dnsName("example.com..")));
        Assert.assertTrue("a well-formed name is still permitted",
            isPermitted(dnsName("example.com"), dnsName("example.com.")));

        // rfc822Name and URI share the guard, applied to the host.
        Assert.assertTrue("two trailing dots on a mail host must be refused",
            isExcluded(emailName("bank.com"), emailName("ceo@bank.com..")));
        Assert.assertTrue("two trailing dots on a URI host must be refused",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example../")));

        // the guard is scoped to the host: a quoted local part may legally carry a doubled dot.
        Assert.assertTrue("a doubled dot in a quoted local part must not be refused, and the host still matches",
            isExcluded(emailName("bank.com"), emailName("\"a..b\"@bank.com")));

        // a bare "." is the root label, not an empty one, and is left alone.
        Assert.assertTrue("a bare root label must not be refused", !isExcluded(dnsName("example.com"), dnsName(".")));

        // nothing is refused where no constraint of that type is in force.
        Assert.assertTrue("an empty label is immaterial with no dNSName constraint",
            !isExcluded(emailName("bank.com"), dnsName("example.com..")));
    }

    // --- additional vectors for this version -----------------------------------------------------

    @Test
    public void testTrailingDotDnsExcluded()
    {
        // this version's dNSName path had no trailing-dot canonicalisation of its own.
        Assert.assertTrue("trailing-dot dNSName must be caught by the excluded bank.com subtree",
            isExcluded(dnsName("bank.com"), dnsName("bank.com.")));
        Assert.assertTrue("trailing-dot dNSName sub domain must be caught by the excluded bank.com subtree",
            isExcluded(dnsName("bank.com"), dnsName("www.bank.com.")));
        Assert.assertTrue("trailing-dot dNSName must be caught by the excluded .bank.com subtree",
            isExcluded(dnsName(".bank.com"), dnsName("www.bank.com.")));
        Assert.assertTrue("trailing-dot dNSName outside the permitted subtree must not be permitted",
            !isPermitted(dnsName("example.com"), dnsName("other.com.")));
    }

    @Test
    public void testTrailingDotEmailForms()
    {
        Assert.assertTrue("trailing-dot mailbox must be caught by the excluded mailbox",
            isExcluded(emailName("ceo@bank.com"), emailName("ceo@bank.com.")));
        Assert.assertTrue("trailing-dot sub domain mail host must be caught by the excluded .bank.com subtree",
            isExcluded(emailName(".bank.com"), emailName("ceo@mail.bank.com.")));
        Assert.assertTrue("trailing-dot mail host is still within a permitted bank.com subtree",
            isPermitted(emailName("bank.com"), emailName("ceo@bank.com.")));
        Assert.assertTrue("trailing-dot mail host outside the permitted subtree must not be permitted",
            !isPermitted(emailName("bank.com"), emailName("ceo@evil.com.")));
        Assert.assertTrue("a doubled dot in a mail host must not be permitted",
            !isPermitted(emailName("bank.com"), emailName("ceo@bank..com")));
        Assert.assertTrue("a leading dot in a mail host must be refused",
            isExcluded(emailName("bank.com"), emailName("ceo@.bank.com")));
    }

    @Test
    public void testTrailingDotUriForms()
    {
        Assert.assertTrue("trailing-dot URI host with a port must be caught by the excluded subtree",
            isExcluded(uriName("competitor.example"), uriName("https://competitor.example.:443/path")));
        Assert.assertTrue("trailing-dot URI sub domain host must be caught by the excluded .competitor.example subtree",
            isExcluded(uriName(".competitor.example"), uriName("https://www.competitor.example./")));
        Assert.assertTrue("trailing-dot URI host is still within a permitted subtree",
            isPermitted(uriName("example.com"), uriName("https://example.com./")));
        Assert.assertTrue("an empty label in a URI host must not be permitted",
            !isPermitted(uriName("example.com"), uriName("https://example.com../")));
        Assert.assertTrue("a doubled inner dot in a URI host must be refused",
            isExcluded(uriName(".competitor.example"), uriName("https://www..competitor.example/")));
    }

    @Test
    public void testDirectoryNameExcludedPrefix()
    {
        GeneralName excludedDN = directoryName("o=Evil, c=US");

        Assert.assertTrue("a subject under the excluded prefix must be excluded",
            isExcluded(excludedDN, directoryName("cn=leaf, o=Evil, c=US")));
        Assert.assertTrue("the excluded name itself must be excluded",
            isExcluded(excludedDN, directoryName("o=Evil, c=US")));
        Assert.assertTrue("an unrelated subject must not be excluded",
            !isExcluded(excludedDN, directoryName("cn=leaf, o=Good, c=US")));
    }

    @Test
    public void testDirectoryNamePrependedVariants()
    {
        GeneralName permittedDN = directoryName("o=TrustedOrg, c=US");

        Assert.assertTrue("subject under the permitted prefix must be permitted",
            isPermitted(permittedDN, directoryName("cn=victim, o=TrustedOrg, c=US")));
        Assert.assertTrue("C=FR,O=Attacker,C=US,O=TrustedOrg,CN=victim must NOT be permitted under C=US,O=TrustedOrg",
            !isPermitted(permittedDN, directoryName("cn=victim, o=TrustedOrg, c=US, o=Attacker, c=FR")));
        Assert.assertTrue("a single prepended RDN must NOT be permitted",
            !isPermitted(permittedDN, directoryName("cn=victim, o=TrustedOrg, c=US, c=FR")));
    }

    @Test
    public void testWellFormedNamesUnaffected()
    {
        Assert.assertTrue(isExcluded(emailName("bank.com"), emailName("ceo@bank.com")));
        Assert.assertTrue(!isExcluded(emailName("bank.com"), emailName("ceo@other.com")));
        Assert.assertTrue(isExcluded(uriName("competitor.example"), uriName("https://competitor.example/")));
        Assert.assertTrue(!isExcluded(uriName("competitor.example"), uriName("https://other.example/")));
        Assert.assertTrue(isExcluded(dnsName("bank.com"), dnsName("www.bank.com")));
        Assert.assertTrue(!isExcluded(dnsName("bank.com"), dnsName("notbank.com")));
        Assert.assertTrue(isPermitted(dnsName("example.com"), dnsName("www.example.com")));
        Assert.assertTrue(isPermitted(dnsName("example.com"), dnsName("example.com")));
        Assert.assertTrue(!isPermitted(dnsName("example.com"), dnsName("other.com")));
        Assert.assertTrue(isPermitted(emailName(".example.com"), emailName("a@mail.example.com")));
        Assert.assertTrue(isPermitted(uriName(".example.com"), uriName("https://www.example.com/x")));
    }

    @Test
    public void testNoConstraintInForce()
        throws Exception
    {
        // with no constraints of the tested type, neither direction refuses a name with an empty label.
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();

        validator.checkPermitted(dnsName("example.com.."));
        validator.checkExcluded(dnsName("example.com.."));
        validator.checkPermitted(emailName("ceo@bank.com.."));
        validator.checkExcluded(emailName("ceo@bank.com.."));
        validator.checkPermitted(uriName("https://competitor.example../"));
        validator.checkExcluded(uriName("https://competitor.example../"));
    }
}

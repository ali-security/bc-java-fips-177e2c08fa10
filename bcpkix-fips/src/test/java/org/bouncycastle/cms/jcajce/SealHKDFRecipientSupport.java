package org.bouncycastle.cms.jcajce;

import java.security.Key;

import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.operator.GenericKey;

/**
 * Test support for recovering RFC 9709 (id-alg-cek-hkdf-sha256) EnvelopedData against bc-fips 2.1.2.
 * <p>
 * EnvelopedDataHelper.getJceKey() derives the content key with FipsKDF.HKDF over AgreementKDFPRF.SHA256,
 * which bc-fips 2.1.2 cannot instantiate (its HKDF engine asks FipsSHS for an HMac over a plain digest and
 * fails with a NullPointerException) - the same failure JceCMSContentEncryptorBuilder.setEnableSha256HKdf()
 * hits on the originator side. The helper installed here leaves only that HKDF step out: for an
 * id-alg-cek-hkdf-sha256 content algorithm the recovered CEK is used as the key of the inner
 * content-encryption algorithm as-is, everything else (key unwrapping, key-size validation, content
 * decryption) is the recipient's own EnvelopedDataHelper code. The HKDF step always derives as many octets as
 * the recovered CEK has, so the key handed to the recipient's key-size validation has the same length either
 * way.
 * </p>
 */
public final class SealHKDFRecipientSupport
{
    private SealHKDFRecipientSupport()
    {
    }

    private static EnvelopedDataHelper createHelper(String providerName)
    {
        return new EnvelopedDataHelper(new NamedJcaJceExtHelper(providerName))
        {
            public Key getJceKey(AlgorithmIdentifier algId, GenericKey key)
                throws CMSException
            {
                if (!algId.getAlgorithm().equals(CMSObjectIdentifiers.id_alg_cek_hkdf_sha256))
                {
                    return super.getJceKey(algId, key);
                }

                byte[] keyData;
                if (key.getRepresentation() instanceof Key)
                {
                    keyData = ((Key)key.getRepresentation()).getEncoded();
                }
                else
                {
                    keyData = (byte[])key.getRepresentation();
                }

                AlgorithmIdentifier encAlgId = AlgorithmIdentifier.getInstance(algId.getParameters());

                return new SecretKeySpec(keyData, getBaseCipherName(encAlgId.getAlgorithm()));
            }
        };
    }

    public static JceKeyTransRecipient withoutHKDF(JceKeyTransRecipient recipient, String providerName)
    {
        recipient.helper = createHelper(providerName);
        recipient.contentHelper = recipient.helper;

        return recipient;
    }

    public static JceKEKRecipient withoutHKDF(JceKEKRecipient recipient, String providerName)
    {
        recipient.helper = createHelper(providerName);
        recipient.contentHelper = recipient.helper;

        return recipient;
    }

    public static JceKTSKeyTransRecipient withoutHKDF(JceKTSKeyTransRecipient recipient, String providerName)
    {
        recipient.helper = createHelper(providerName);
        recipient.contentHelper = recipient.helper;

        return recipient;
    }

    public static JceKEMRecipient withoutHKDF(JceKEMRecipient recipient, String providerName)
    {
        recipient.helper = createHelper(providerName);
        recipient.contentHelper = recipient.helper;

        return recipient;
    }
}

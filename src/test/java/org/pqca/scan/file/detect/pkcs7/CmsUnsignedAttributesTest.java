/*
 * CBOMkit CLI
 * Copyright (C) 2026 PQCA
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.scan.file.detect.pkcs7;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.CmsSignatures.*;

import java.util.List;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.material.ObservedCmsSignature.SignerRole;

class CmsUnsignedAttributesTest {
    @Test
    void readsOnlySignatureTimeStampsAndSkipsMalformedSiblings() throws Exception {
        // The same token under a different attribute OID is not a signature time stamp.
        var signed = sign(false, List.of(), signer("doc", "secp256r1", "SHA512withECDSA", false));
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var token = timestampToken(original, timestampAuthority(), true);
        var other =
                new Attribute(PKCSObjectIdentifiers.id_aa_ets_contentTimestamp, new DERSet(token));
        var stamped =
                withUnsignedAttributes(
                        original, other, new DERSequence(), timestamps(new DERSequence(), token));

        // The imprint and authority signer come from different fields in the token.
        var decoded =
                CmsUnsignedAttributes.read(stamped, SignerRole.DOCUMENT, new CmsLimits("test"))
                        .timestamps();
        assertEquals(1, decoded.size());
        var timestamp = decoded.getFirst();
        var inner = SignedData.getInstance(token.getContent());
        assertEquals(token, timestamp.token());
        assertEquals(NISTObjectIdentifiers.id_sha256, timestamp.imprintAlgorithm().getAlgorithm());
        assertEquals(inner.getSignerInfos().getObjectAt(0), timestamp.signer());
        assertEquals(inner.getCertificates(), timestamp.certificates());
    }

    @Test
    void rejectsIncompleteTokensAndOtherContentTypes() throws Exception {
        // Keep a valid signer and certificate while damaging the encapsulated TSTInfo.
        var signed = sign(false, List.of(), signer("doc", "secp256r1", "SHA512withECDSA", false));
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var token = timestampToken(original, timestampAuthority(), true);
        var inner = SignedData.getInstance(token.getContent());
        var tsa = inner.getSignerInfos().getObjectAt(0);
        var damaged =
                new SignedData(
                        inner.getDigestAlgorithms(),
                        new ContentInfo(
                                PKCSObjectIdentifiers.id_ct_TSTInfo,
                                new DEROctetString(new byte[] {1})),
                        inner.getCertificates(),
                        inner.getCRLs(),
                        inner.getSignerInfos());

        // Neither the attribute OID nor a readable CMS envelope is sufficient on its own.
        var invalid =
                timestamps(
                        new ContentInfo(CMSObjectIdentifiers.data, inner),
                        new ContentInfo(CMSObjectIdentifiers.signedData, null),
                        new ContentInfo(CMSObjectIdentifiers.signedData, signed),
                        new ContentInfo(CMSObjectIdentifiers.signedData, damaged),
                        ContentInfo.getInstance(replaceSigners(inner)),
                        ContentInfo.getInstance(replaceSigners(inner, tsa, tsa)),
                        ContentInfo.getInstance(replaceSigners(inner, new DERSequence())));
        var stamped = withUnsignedAttributes(original, invalid);
        assertTrue(
                CmsUnsignedAttributes.read(stamped, SignerRole.DOCUMENT, new CmsLimits("test"))
                        .timestamps()
                        .isEmpty());
    }
}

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

import java.util.List;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.x509.Certificate;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.Pkcs7Bundles;

class Pkcs7ParserTest {
    @Test
    void anUnreadableEntryDoesNotHideTheRestOfTheSet() throws Exception {
        Certificate first = Pkcs7Bundles.certificate("first").toASN1Structure();
        Certificate last = Pkcs7Bundles.certificate("last").toASN1Structure();

        // An entry that is a sequence but not a certificate, as an attribute certificate would be.
        DERSequence notACertificate = new DERSequence(new ASN1Integer(7));
        byte[] der = Pkcs7Bundles.der(List.of(first, notACertificate, last));

        var subjects =
                Pkcs7Parser.certificates(ContentInfo.getInstance(der)).stream()
                        .map(holder -> holder.getSubject().toString())
                        .sorted()
                        .toList();
        assertEquals(List.of("CN=first", "CN=last"), subjects);
    }

    @Test
    void signedDataWithoutCertificatesYieldsNothing() throws Exception {
        byte[] der = Pkcs7Bundles.der(List.of());
        assertEquals(List.of(), Pkcs7Parser.certificates(ContentInfo.getInstance(der)));

        // Other CMS content types, such as enveloped data, hold no certificate set.
        byte[] enveloped =
                new ContentInfo(CMSObjectIdentifiers.envelopedData, new DERSequence())
                        .getEncoded(ASN1Encoding.DER);
        assertEquals(List.of(), Pkcs7Parser.certificates(ContentInfo.getInstance(enveloped)));
    }
}

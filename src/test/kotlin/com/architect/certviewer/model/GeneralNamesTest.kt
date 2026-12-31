package com.architect.certviewer.model

import com.architect.certviewer.X509ParserService
import com.architect.certviewer.asn1.Der
import org.junit.Assert.assertEquals
import org.junit.Test

class GeneralNamesTest {
    // Generated with openssl req: every name below on an RSA and an EC key.
    private val names = listOf(
        "otherName: UPN (1.3.6.1.4.1.311.20.2.3): josé@corp.example.test",
        "otherName: SmtpUTF8Mailbox (1.3.6.1.5.5.7.8.9): mail@example.test",
        "otherName: KRB5PrincipalName (1.3.6.1.5.2.2): DER:3028A00E1B0C4558414D504C452E54455354A1163014A003020102A10D300B1B04686F73741B03646331",
        "otherName: NTDS Replication (1.3.6.1.4.1.311.25.1): DER:041000112233445566778899AABBCCDDEEFF",
        "DirName: CN=Dir Name,O=Example Org,C=AR",
        "RID: 1.2.3.4.5",
        "DNS: dc1.example.test",
        "IP: 192.0.2.1",
        "IP: 2001:db8:0:0:0:0:0:1",
        "email: a@example.test",
        "URI: https://example.test/a,b",
    )

    @Test
    fun certificatesShowEveryNameType() {
        for (key in listOf("rsa", "ec")) {
            val parser = X509ParserService()
            val certificate = parser.parseCertificate(resource("san-$key.pem").decodeToString()) ?: error("$key fixture must parse")
            assertEquals(key, names, parser.getSubjectAlternativeNames(certificate))
        }
    }

    @Test
    fun requestsShowEveryNameType() {
        for (key in listOf("rsa", "ec")) {
            val document = CertificateDocuments.parse(resource("san-$key.csr")) as CertificateDocument.Requests
            assertEquals(key, names, document.requests.single().subjectAlternativeNames)
        }
    }

    @Test
    fun namesThatCannotBeDecodedAreShownAsDer() {
        val upn = Der.tlv(0xA0, Der.oid("1.3.6.1.4.1.311.20.2.3") + Der.explicit(0, Der.tlv(Der.BMP_STRING, "josé@corp".toByteArray(Charsets.UTF_16BE))))
        val sequence = Der.sequence(upn, Der.tlv(0x80, "x".toByteArray()), Der.tlv(0xA3, ByteArray(0)), Der.tlv(0xA4, Der.sequence()))

        assertEquals(
            listOf("otherName: UPN (1.3.6.1.4.1.311.20.2.3): josé@corp", "unknown: DER:800178", "unknown: DER:A300", "DirName: (empty)"),
            GeneralNames.describe(sequence),
        )
    }

    private fun resource(name: String): ByteArray = javaClass.getResourceAsStream("/san/$name")!!.readBytes()
}

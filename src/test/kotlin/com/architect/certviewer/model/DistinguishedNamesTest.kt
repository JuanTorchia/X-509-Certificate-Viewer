package com.architect.certviewer.model

import com.architect.certviewer.X509ParserService
import com.architect.certviewer.asn1.Der
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.security.auth.x500.X500Principal

class DistinguishedNamesTest {
    // Generated with openssl req: Active Directory, eIDAS, EV and personal attributes, a multi-valued RDN and a private OID.
    private val subject = "1.3.6.1.4.1.99999.1=internal 42,emailAddress=jperez@example.test,UID=jperez,title=Engineer,surname=Pérez,givenName=Juan," +
        "CN=Juan Pérez+serialNumber=CUIT 20123456789,STREET=Av. Siempreviva 742,postalCode=C1000,O=José\\, S.A.," +
        "organizationIdentifier=VATAR-30123456789,jurisdictionC=AR,businessCategory=Private Organization,C=AR,DC=example,DC=test"

    @Test
    fun certificatesAndRequestsShowEveryAttribute() {
        for (key in listOf("rsa", "ec")) {
            val certificate = X509ParserService().parseCertificate(resource("names-$key.pem").decodeToString()) ?: error("$key fixture must parse")
            assertEquals(key, subject, certificate.subjectX500Principal.readableName)
            assertEquals(key, "emailAddress=pki@example.test,serialNumber=CA-7,CN=CertView Test Names CA,DC=example,DC=test", certificate.issuerX500Principal.readableName)
            assertEquals(key, "Juan Pérez", Validity.label(certificate))

            val document = CertificateDocuments.parse(resource("names-$key.csr")) as CertificateDocument.Requests
            assertEquals(key, subject, document.requests.single().subject.readableName)
        }
    }

    @Test
    fun namesThatWereAlreadyReadableDoNotChange() {
        for (name in listOf("", "CN=plain", "CN=a\\,b\\+c\\=d\\\"e\\\\f\\<g\\>h\\;i,O=\\#x,OU=\\ y\\ ,L=Ñandú,ST=s,C=AR", "UID=u+CN=n,DC=corp,STREET=1")) {
            val principal = X500Principal(X500Principal(name).encoded) // a multi-valued RDN is a sorted SET once encoded
            assertEquals(principal.name, principal.readableName)
        }
        val roots = ChromeP256.bundledRoots.map { it.subjectX500Principal }
        assertTrue(roots.isNotEmpty())
        roots.forEach { root ->
            if ("=#" in root.name) assertTrue(root.readableName, "=#" !in root.readableName) else assertEquals(root.name, root.readableName)
        }
    }

    @Test
    fun everyStringTypeIsDecodedAndOtherValuesStayAsDer() {
        fun rdn(oid: String, tag: Int, value: ByteArray) = Der.tlv(Der.SET, Der.sequence(Der.oid(oid), Der.tlv(tag, value)))
        val principal = X500Principal(
            Der.sequence(
                rdn("2.5.4.5", 0x12, "123 456".toByteArray()),
                rdn("2.5.4.10", Der.T61_STRING, "José".toByteArray(Charsets.ISO_8859_1)),
                rdn("2.5.4.41", Der.BMP_STRING, "Ñandú".toByteArray(Charsets.UTF_16BE)),
                rdn("2.5.4.45", Der.BIT_STRING, byteArrayOf(0, 0x2B)),
            ),
        )

        assertEquals("x500UniqueIdentifier=#0302002B,name=Ñandú,O=José,serialNumber=123 456", principal.readableName)
    }

    private fun resource(name: String): ByteArray = javaClass.getResourceAsStream("/names/$name")!!.readBytes()
}

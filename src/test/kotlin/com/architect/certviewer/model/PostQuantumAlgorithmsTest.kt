package com.architect.certviewer.model

import com.architect.certviewer.asn1.Asn1Tree
import com.architect.certviewer.asn1.Asn1Node
import com.architect.certviewer.asn1.Oids
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.util.Base64

/** Certificates, CSRs and CRLs generated with OpenSSL 3.5 (`openssl genpkey -algorithm ML-DSA-44`, …). */
class PostQuantumAlgorithmsTest {
    private val cases = listOf(
        "mldsa44" to "ML-DSA-44",
        "mldsa87" to "ML-DSA-87",
        "slhdsa-sha2-128s" to "SLH-DSA-SHA2-128s",
        "slhdsa-shake-256f" to "SLH-DSA-SHAKE-256f",
        "ed448" to "Ed448",
    )

    @Test
    fun namesEveryMlDsaAndSlhDsaParameterSet() {
        assertEquals(listOf("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"), (17..19).map { Oids.signatureAlgorithm("2.16.840.1.101.3.4.3.$it") })
        assertEquals(
            listOf(
                "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
                "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
            ),
            (20..31).map { Oids.signatureAlgorithm("2.16.840.1.101.3.4.3.$it") },
        )
    }

    @Test
    fun namesSignatureAndPublicKeyOfCertificates() {
        cases.forEach { (file, name) ->
            val cert = factory().generateCertificate(ByteArrayInputStream(resource("$file-ca.crt"))) as X509Certificate
            assertEquals(file, name, Oids.signatureAlgorithm(cert.sigAlgOID))
            assertEquals(file, name, PublicKeys.describe(cert.publicKey))
            val labels = flatten(Asn1Tree.build(cert.encoded))
            assertTrue("$file ASN.1 tree: $labels", labels.count { it.endsWith("($name)") } == 3)
        }
    }

    @Test
    fun namesSignatureAndPublicKeyOfRequests() {
        cases.forEach { (file, name) ->
            val request = CertificateRequests.parse(der(resource("$file.csr")))
            assertEquals(file, name, request.signatureAlgorithm)
            assertEquals(file, name, request.publicKeyDescription)
            assertNotEquals("$file signature must not be reported as bad", false, request.signatureValid)
        }
    }

    @Test
    fun namesSignatureOfRevocationLists() {
        cases.forEach { (file, name) ->
            val crl = factory().generateCRL(ByteArrayInputStream(resource("$file.crl"))) as X509CRL
            assertEquals(file, name, Oids.signatureAlgorithm(crl.sigAlgOID))
        }
    }

    private fun factory() = CertificateFactory.getInstance("X.509")

    private fun resource(name: String): ByteArray = requireNotNull(javaClass.getResourceAsStream("/pqc/$name")) { name }.use { it.readAllBytes() }

    private fun der(pem: ByteArray): ByteArray =
        Base64.getMimeDecoder().decode(String(pem, Charsets.US_ASCII).replace(Regex("-----[^-]+-----"), ""))

    private fun flatten(node: Asn1Node): List<String> = listOf(node.label) + node.children.flatMap(::flatten)
}

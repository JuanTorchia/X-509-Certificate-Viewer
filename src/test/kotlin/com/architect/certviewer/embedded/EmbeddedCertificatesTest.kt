package com.architect.certviewer.embedded

import com.architect.certviewer.model.Validity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import java.util.Base64

class EmbeddedCertificatesTest {
    private fun fixture(name: String): String =
        requireNotNull(javaClass.getResourceAsStream("/embedded/$name")) { name }.use { String(it.readBytes(), Charsets.UTF_8) }

    private fun names(text: String) = EmbeddedCertificates.find(text).map { span -> span.certificates.map(Validity::label) }

    private fun random(): String = Base64.getEncoder().encodeToString(ByteArray(900).also(SecureRandom()::nextBytes))

    @Test
    fun kubeconfigCertificateDataIsFoundAndClientKeyDataIgnored() {
        val text = fixture("kubeconfig.yaml")
        assertEquals(listOf(listOf("CertView Test Public Root P-384"), listOf("p256.example.test")), names(text))
        val keyLine = text.lines().single { "client-key-data" in it }
        assertTrue(EmbeddedCertificates.find(text).none { keyLine.contains(text.substring(it.start, it.end)) })
    }

    @Test
    fun traefikAcmeJsonCertificateBundle() {
        val text = fixture("acme.json")
        assertEquals(listOf(listOf("p256.example.test", "CertView Test Issuing CA rsa")), names(text))
        val span = EmbeddedCertificates.find(text).single()
        assertTrue(text.substring(span.start - 16, span.start).contains("\"certificate\""))
    }

    @Test
    fun samlMetadataWithAndWithoutPrefixAndWrappedLines() {
        val text = fixture("saml-metadata.xml")
        assertEquals(listOf(listOf("p256.example.test"), listOf("CertView Test Public Root P-384")), names(text))
        EmbeddedCertificates.find(text).forEach { span ->
            val value = text.substring(span.start, span.end)
            assertTrue(value, value.first().isLetterOrDigit() && !value.last().isWhitespace())
        }
    }

    @Test
    fun jwksX5cEntries() {
        assertEquals(listOf(listOf("p256.example.test"), listOf("CertView Test Issuing CA rsa")), names(fixture("jwks.json")))
    }

    @Test
    fun kubernetesSecretTlsCrt() {
        val pem = fixture("acme.json").let { EmbeddedCertificates.find(it).single().certificates }
        val bundle = Base64.getEncoder().encodeToString(com.architect.certviewer.tools.CertificateTools.toPem(pem).toByteArray())
        val yaml = "kind: Secret\ndata:\n  tls.crt: $bundle\n  tls.key: ${random()}\n"
        assertEquals(listOf(listOf("p256.example.test", "CertView Test Issuing CA rsa")), names(yaml))
    }

    @Test
    fun randomBase64UnderCertificateKeysIsNotReported() {
        val text = listOf(
            "certificate-authority-data: ${random()}",
            "client-certificate-data: ${random()}",
            "{\"certificate\": \"${random()}\", \"x5c\": [\"${random()}\", \"${random()}\"]}",
            "<ds:X509Certificate>${random()}</ds:X509Certificate>",
            "tls.crt: ${random()}",
        ).joinToString("\n")
        assertTrue(EmbeddedCertificates.find(text).isEmpty())
        assertTrue(EmbeddedCertificates.decode(random()).isEmpty())
    }

    @Test
    fun decodesSelectionsLikeTheVsCodeExtension() {
        val certificates = EmbeddedCertificates.find(fixture("jwks.json")).flatMap { it.certificates }
        val pem = com.architect.certviewer.tools.CertificateTools.toPem(certificates)
        assertEquals(2, EmbeddedCertificates.decode(pem).size)
        assertEquals(2, EmbeddedCertificates.decode("{\"cert\": \"${pem.replace("\n", "\\n")}\"}").size)
        assertEquals(1, EmbeddedCertificates.decode(Base64.getEncoder().encodeToString(certificates.first().encoded)).size)
        assertEquals(2, EmbeddedCertificates.decode(Base64.getEncoder().encodeToString(pem.toByteArray())).size)
        assertEquals(2, EmbeddedCertificates.decode(pem + pem).size)
    }
}

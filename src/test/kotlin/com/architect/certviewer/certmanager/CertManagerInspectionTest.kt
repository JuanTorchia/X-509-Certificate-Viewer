package com.architect.certviewer.certmanager

import com.intellij.codeInsight.daemon.impl.HighlightInfo
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import org.jetbrains.yaml.psi.YAMLFile
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class CertManagerInspectionTest : BasePlatformTestCase() {
    override fun setUp() {
        super.setUp()
        myFixture.enableInspections(CertManagerInspection())
    }

    fun testOfficialCertManagerTutorialExamplesHaveNoFindings() {
        listOf("official-examples.yaml", "upstream-resources.yaml", "post-quantum.yaml").forEach { fixture ->
            val text = requireNotNull(javaClass.getResourceAsStream("/cert-manager/$fixture"))
                .readAllBytes()
                .toString(StandardCharsets.UTF_8)
            myFixture.configureByText(fixture, text)
            assertEmpty(fixture, findings())
        }
    }

    fun testCertificateDiagnosticsCoverReferencesHostsRenewalAndKeys() {
        myFixture.configureByText(
            "resources.yaml",
            """
            apiVersion: cert-manager.io/v1
            kind: Certificate
            metadata:
              name: api
              namespace: apps
            spec:
              secretName: api-tls
              duration: 30m
              renewBefore: 30m
              dnsNames: [other.example.com]
              issuerRef:
                name: missing
              privateKey:
                algorithm: RSA
                size: 1024
                rotationPolicy: Never
            ---
            apiVersion: networking.k8s.io/v1
            kind: Ingress
            metadata:
              name: api
              namespace: apps
            spec:
              tls:
                - secretName: api-tls
                  hosts: [api.example.com]
            """.trimIndent(),
        )

        val messages = findings().mapNotNull(HighlightInfo::getDescription)
        assertEquals(6, messages.size)
        assertTrue(messages.any { it.contains("one-hour minimum") })
        assertTrue(messages.any { it.contains("renewBefore must be shorter") })
        assertTrue(messages.any { it.contains("at least 2048") })
        assertTrue(messages.any { it.contains("reuses the private key") })
        assertTrue(messages.any { it.contains("was not found") })
        assertTrue(messages.any { it.contains("api.example.com") })
    }

    fun testPublicExampleKeepsItsDocumentedDiagnostics() {
        val text = Files.readString(Path.of("examples/cert-manager/certificate-with-findings.yaml"))
        myFixture.configureByText("certificate-with-findings.yaml", text)

        val messages = findings().mapNotNull(HighlightInfo::getDescription)
        assertEquals(messages.toString(), 6, messages.size)
        assertTrue(messages.any { it.contains("one-hour minimum") })
        assertTrue(messages.any { it.contains("renewBefore must be shorter") })
        assertTrue(messages.any { it.contains("at least 2048") })
        assertTrue(messages.any { it.contains("reuses the private key") })
        assertTrue(messages.any { it.contains("was not found") })
        assertTrue(messages.any { it.contains("api.example.test") })
    }

    fun testMlDsaParameterSetIsCheckedAndUnknownAlgorithmsStillReported() {
        listOf(44, 65, 87).forEach { size ->
            assertEmpty("MLDSA $size", certificateMessages("  dnsNames: [a.example.com]\n  privateKey: { algorithm: MLDSA, size: $size }"))
        }
        assertEquals(
            listOf("ML-DSA key size must be 44, 65, or 87 (the ML-DSA parameter set)."),
            certificateMessages("  dnsNames: [a.example.com]\n  privateKey: { algorithm: MLDSA, size: 2048 }"),
        )
        assertEquals(
            listOf("Private-key algorithm DSA is not supported by cert-manager."),
            certificateMessages("  dnsNames: [a.example.com]\n  privateKey: { algorithm: DSA, size: 2048 }"),
        )
    }

    fun testDuplicateDnsNamesAreReportedAsTheWebhookDoes() {
        assertEquals(
            listOf("dnsNames repeats a.example.com; cert-manager 1.22 and later reject duplicate names."),
            certificateMessages("  dnsNames: [a.example.com, b.example.com, a.example.com]"),
        )
        assertEmpty(certificateMessages("  dnsNames: [a.example.com, A.example.com, '*.example.com']"))
        assertEmpty(certificateMessages("  dnsNames:\n    - \"{{ .Values.host }}\"\n    - \"{{ .Values.host }}\""))
    }

    private fun certificateMessages(spec: String): List<String> {
        myFixture.configureByText("certificate.yaml", "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata: { name: api }\nspec:\n$spec\n")
        return findings().mapNotNull(HighlightInfo::getDescription)
    }

    fun testAcmeAndCaIssuerDiagnostics() {
        myFixture.configureByText(
            "issuers.yaml",
            """
            apiVersion: cert-manager.io/v1
            kind: ClusterIssuer
            metadata: { name: broken-acme }
            spec:
              acme:
                solvers:
                  - http01:
                      ingress: {}
                  - dns01:
                      cloudflare:
                        email: user@example.com
            ---
            apiVersion: cert-manager.io/v1
            kind: Issuer
            metadata: { name: local-ca, namespace: pki }
            spec:
              ca:
                secretName: root-ca
            """.trimIndent(),
        )

        val messages = findings().mapNotNull(HighlightInfo::getDescription)
        assertEquals(3, messages.size)
        assertTrue(messages.any { it.contains("ingressClassName") })
        assertTrue(messages.any { it.contains("no Secret reference") })
        assertTrue(messages.any { it.contains("root-ca") })
    }

    fun testCertificateRequestIsHoverOnly() {
        val file = myFixture.configureByText(
            "request.yaml",
            """
            apiVersion: cert-manager.io/v1
            kind: CertificateRequest
            metadata:
              name: api
            spec:
              duration: 24h
              dnsNames: [api.example.com]
              issuerRef: { name: internal }
            """.trimIndent(),
        ) as YAMLFile

        assertEmpty(findings())
        val element = file.findElementAt(file.text.indexOf("api.example.com"))
        val documentation = CertManagerDocumentationProvider().generateDoc(element, element)
        assertNotNull(documentation)
        assertTrue(documentation!!.contains("api.example.com"))
        assertTrue(documentation.contains("Read-only request preview"))
    }

    fun testOfficialSchemaIsBundledAndOffersCertificateFields() {
        val provider = CertManagerJsonSchemaProviderFactory().getProviders(project).single()
        val schemaFile = requireNotNull(provider.schemaFile)
        assertTrue(schemaFile.isValid)
        assertTrue(String(schemaFile.contentsToByteArray()).contains("v1.22.0"))

        myFixture.configureByText(
            "certificate.yaml",
            """
            apiVersion: cert-manager.io/v1
            kind: Certificate
            metadata:
              name: api
            spec:
              <caret>
            """.trimIndent(),
        )
        myFixture.completeBasic()
        val variants = myFixture.lookupElementStrings.orEmpty()
        assertContainsElements(variants, "secretName", "dnsNames", "issuerRef", "privateKey")
    }

    private fun findings(): List<HighlightInfo> =
        myFixture.doHighlighting().filter { it.inspectionToolId == CertManagerInspection.SHORT_NAME }
}

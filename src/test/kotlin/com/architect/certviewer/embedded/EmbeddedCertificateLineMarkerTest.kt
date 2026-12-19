package com.architect.certviewer.embedded

import com.intellij.testFramework.fixtures.BasePlatformTestCase

class EmbeddedCertificateLineMarkerTest : BasePlatformTestCase() {
    private fun fixture(name: String): String =
        requireNotNull(javaClass.getResourceAsStream("/embedded/$name")) { name }.use { String(it.readBytes(), Charsets.UTF_8) }

    private fun gutters() = myFixture.findAllGutters().filter { it.tooltipText?.contains("CertView viewer") == true }

    fun testKubeconfigGetsOneGutterIconPerCertificateValue() {
        myFixture.configureByText("config.yaml", fixture("kubeconfig.yaml"))
        val gutters = gutters()
        assertEquals(2, gutters.size)
        assertTrue(gutters[0].tooltipText!!.contains("CertView Test Public Root P-384"))
    }

    fun testJwksAndSamlFilesGetGutterIcons() {
        myFixture.configureByText("jwks.json", fixture("jwks.json"))
        assertEquals(2, gutters().size)
        myFixture.configureByText("metadata.xml", fixture("saml-metadata.xml"))
        assertEquals(2, gutters().size)
    }

    fun testPlainTextWithoutCertificatesGetsNothing() {
        myFixture.configureByText("notes.txt", "certificate: not base64 at all\n")
        assertEmpty(gutters())
    }
}

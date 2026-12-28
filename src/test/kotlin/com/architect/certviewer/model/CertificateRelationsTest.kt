package com.architect.certviewer.model

import com.architect.certviewer.TestPki
import com.architect.certviewer.model.CertificateRole.INDEPENDENT
import com.architect.certviewer.model.CertificateRole.ISSUER
import com.architect.certviewer.model.CertificateRole.MAIN
import org.junit.Assert.assertEquals
import org.junit.Test
import java.security.cert.X509Certificate

class CertificateRelationsTest {
    private val rootKey = TestPki.ec()
    private val intermediateKey = TestPki.ec()
    private val root = TestPki.certificate("Root", key = rootKey, ca = true)
    private val intermediate = TestPki.certificate("Intermediate", key = intermediateKey, issuerCn = "Root", issuerKey = rootKey, ca = true)
    private val leaf = TestPki.certificate("leaf.example", issuerCn = "Intermediate", issuerKey = intermediateKey)
    private val otherRoot = TestPki.certificate("Other Root", key = TestPki.ec(), ca = true)
    private val thirdRoot = TestPki.certificate("Third Root", key = TestPki.ec(), ca = true)

    @Test
    fun `a chain links every certificate to the next one`() {
        assertRelations(listOf(leaf, intermediate, root), MAIN to true, ISSUER to true, ISSUER to false)
    }

    @Test
    fun `the roots of a CA bundle are independent`() {
        assertRelations(listOf(root, otherRoot, thirdRoot), INDEPENDENT to false, INDEPENDENT to false, INDEPENDENT to false)
    }

    @Test
    fun `a mix links only the related certificates`() {
        assertRelations(
            listOf(otherRoot, leaf, intermediate, root, thirdRoot),
            INDEPENDENT to false, MAIN to true, ISSUER to true, ISSUER to false, INDEPENDENT to false,
        )
    }

    @Test
    fun `an unordered chain keeps the roles and links only neighbours`() {
        assertRelations(listOf(root, leaf, intermediate), ISSUER to false, MAIN to true, ISSUER to false)
    }

    @Test
    fun `a matching issuer name signed by another key is not a relation`() {
        val impostor = TestPki.certificate("Intermediate", key = TestPki.ec(), ca = true)
        assertRelations(listOf(leaf, impostor), INDEPENDENT to false, INDEPENDENT to false)
    }

    @Test
    fun `a repeated root is not a chain`() {
        assertRelations(listOf(root, root), INDEPENDENT to false, INDEPENDENT to false)
    }

    @Test
    fun `a single certificate is the main one`() {
        assertRelations(listOf(leaf), MAIN to false)
        assertRelations(listOf(root), MAIN to false)
    }

    private fun assertRelations(certificates: List<X509Certificate>, vararg expected: Pair<CertificateRole, Boolean>) {
        assertEquals(expected.toList(), CertificateRelations.of(certificates).map { it.role to it.issuedByNext })
    }
}

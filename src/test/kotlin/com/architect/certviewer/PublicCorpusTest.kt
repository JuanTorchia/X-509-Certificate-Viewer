package com.architect.certviewer

import com.architect.certviewer.certmanager.CertManagerValidator
import com.architect.certviewer.certmanager.CertManagerYaml
import com.architect.certviewer.model.CertificateDocument
import com.architect.certviewer.model.CertificateDocuments
import com.architect.certviewer.radar.RadarRules
import com.architect.certviewer.settings.Pkcs12AlgorithmInspector
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import org.jetbrains.yaml.psi.YAMLFile
import org.junit.Assume.assumeTrue
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import kotlin.io.path.readBytes
import kotlin.io.path.readLines
import kotlin.io.path.readText
import kotlin.system.measureTimeMillis

class PublicCorpusTest : BasePlatformTestCase() {
    fun testPinnedPublicCorpusParsesWithoutUnhandledExceptions() {
        val configured = System.getenv("CERTVIEW_CORPUS_DIR")
        assumeTrue("CERTVIEW_CORPUS_DIR is not configured", !configured.isNullOrBlank())
        val root = Path.of(configured).toAbsolutePath().normalize()
        val rows = root.resolve("index.tsv").readLines().drop(1).filter(String::isNotBlank)
        assertTrue("Unexpected corpus size: ${rows.size}", rows.size in 50..200)

        rows.forEachIndexed { index, row ->
            val columns = row.split('\t')
            assertEquals("Malformed corpus index row: $row", 6, columns.size)
            val kind = columns[0]
            val repo = columns[2]
            val sourcePath = columns[4]
            val localPath = columns[5]
            val file = root.resolve(localPath).normalize()
            assertTrue("Corpus path escaped its root: $localPath", file.startsWith(root))
            assertTrue("Missing corpus file: $file", Files.isRegularFile(file))
            val source = "$repo/$sourcePath"
            try {
                when (kind) {
                    "certificate", "pkcs7" -> {
                        val document = CertificateDocuments.parse(file.readBytes())
                        assertTrue("$source did not parse as certificates: $document", document is CertificateDocument.Certificates)
                        val certificates = (document as CertificateDocument.Certificates).certificates
                        RadarRules.analyze(certificates, null, Instant.now(), 30)
                    }
                    "crl" -> assertTrue(
                        "$source did not parse as a CRL",
                        CertificateDocuments.parse(file.readBytes()) is CertificateDocument.RevocationLists,
                    )
                    "csr" -> assertTrue(
                        "$source did not parse as a CSR",
                        CertificateDocuments.parse(file.readBytes()) is CertificateDocument.Requests,
                    )
                    "pkcs12" -> assertNotNull("$source is not a readable PKCS#12 container", Pkcs12AlgorithmInspector.inspect(file.readBytes()))
                    "jks" -> {
                        val bytes = file.readBytes()
                        assertTrue("$source is not a JKS container", bytes.size >= 4 && bytes.take(4) == listOf(0xFE.toByte(), 0xED.toByte(), 0xFE.toByte(), 0xED.toByte()))
                    }
                    "yaml" -> {
                        val text = file.readText()
                        val elapsed = measureTimeMillis {
                            val yaml = myFixture.configureByText("corpus-$index.yaml", text) as YAMLFile
                            val all = CertManagerYaml.allResources(yaml)
                            CertManagerValidator.validate(CertManagerYaml.resources(yaml), all, complete = false)
                        }
                        if (text.lineSequence().count() > 5_000) {
                            assertTrue("$source took ${elapsed}ms", elapsed < 1_000)
                        }
                    }
                    else -> fail("Unknown corpus kind $kind for $source")
                }
            } catch (error: Throwable) {
                throw AssertionError("$source failed corpus validation", error)
            }
        }
    }

    fun testCertManagerParsingAndLintingStayBelowOneSecondBeyondFiveThousandLines() {
        val configured = System.getenv("CERTVIEW_CORPUS_DIR")
        assumeTrue("CERTVIEW_CORPUS_DIR is not configured", !configured.isNullOrBlank())
        val root = Path.of(configured).toAbsolutePath().normalize()
        val yamlFiles = root.resolve("index.tsv").readLines().drop(1)
            .filter(String::isNotBlank)
            .map { it.split('\t') }
            .filter { it[0] == "yaml" }
            .map { root.resolve(it[5]) }
        val sample = yamlFiles.maxBy { it.readLines().size }.readText()
        val copies = (5_100 + sample.lineSequence().count() - 1) / sample.lineSequence().count()
        val large = List(copies) { sample }.joinToString("\n---\n")
        assertTrue(large.lineSequence().count() > 5_000)

        val elapsed = measureTimeMillis {
            val yaml = myFixture.configureByText("large-corpus.yaml", large) as YAMLFile
            val all = CertManagerYaml.allResources(yaml)
            CertManagerValidator.validate(CertManagerYaml.resources(yaml), all, complete = false)
        }

        assertTrue("5,000-line cert-manager document took ${elapsed}ms", elapsed < 1_000)
    }
}

package com.architect.certviewer.bundle

import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import javax.naming.ldap.LdapName

enum class BundleSeverity { ERROR, WARNING, INFO }

enum class BundleFindingCode { KEY_MISMATCH, KEY_ENCRYPTED, CHAIN_ORDER, MISSING_ISSUER }

/** [startOffset]..[endOffset] is the `-----BEGIN ...-----` header of the block the finding refers to. */
data class BundleFinding(
    val code: BundleFindingCode,
    val severity: BundleSeverity,
    val message: String,
    val startOffset: Int,
    val endOffset: Int,
)

/** [reorderedText] is the full text with certificates rewritten leaf → intermediates → root; set only when the order is wrong. */
data class BundleReview(val findings: List<BundleFinding>, val reorderedText: String? = null)

/** PEM text from a sibling file with the same base name (server.crt ↔ server.key). */
data class CompanionFile(val fileName: String, val text: String)

/**
 * Reviews a PEM file that holds a certificate chain and/or private keys. Offline and read-only:
 * keys are never decrypted and no password is asked for. Mirrors the CertView VS Code bundle review.
 */
object PemBundleReview {
    // System trust bundles hold 100-450 certificates.
    const val MAX_CERTIFICATES = 1_000

    private val PEM_BLOCK = Regex("-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \\1-----", RegexOption.DOT_MATCHES_ALL)
    private val PRIVATE_KEY_TYPE = Regex("(?:^| )PRIVATE KEY$")
    private val CERTIFICATE_HEADER = Regex("-----BEGIN CERTIFICATE-----")
    private val PRIVATE_KEY_HEADER = Regex("-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")

    private class PemBlock(val type: String, val body: String, val start: Int, val end: Int, val headerEnd: Int)

    private class ReviewCert(val block: PemBlock, val x509: X509Certificate) {
        val label: String = commonName(x509) ?: x509.serialNumber.toString(16).uppercase()
        val spkiSha256: ByteArray = sha256(x509.publicKey.encoded)
        val isCA: Boolean = x509.basicConstraints >= 0
        val selfSigned: Boolean = issuedBy(x509, x509)
    }

    private class ReviewKey(val block: PemBlock, val encrypted: Boolean, val spkiSha256: ByteArray?)

    private class Chain(val leaf: ReviewCert?, val path: List<ReviewCert>, val ordered: List<ReviewCert>?)

    /**
     * Companion lookup rule shared with VS Code: only a file with certificates and no key (look for `.key`)
     * or keys and no certificates (look for `.crt`, `.pem`, `.cer`) uses a sibling.
     */
    fun companionExtensions(text: String): List<String> {
        val hasCertificate = CERTIFICATE_HEADER.containsMatchIn(text)
        val hasPrivateKey = PRIVATE_KEY_HEADER.containsMatchIn(text)
        return when {
            hasCertificate == hasPrivateKey -> emptyList()
            hasCertificate -> listOf("key")
            else -> listOf("crt", "pem", "cer")
        }
    }

    fun review(text: String, companion: CompanionFile? = null): BundleReview {
        val blocks = locateBlocks(text)
        val certs = certificatesFrom(blocks)
        val keys = privateKeysFrom(blocks)
        val findings = mutableListOf<BundleFinding>()

        val companionBlocks = companion?.let { locateBlocks(it.text) }.orEmpty()
        val chainCerts = certs.ifEmpty { certificatesFrom(companionBlocks) }
        val chain = buildChain(chainCerts)

        if (certs.isNotEmpty() && keys.isEmpty() && companion != null) {
            val anchor = chain.leaf ?: certs.first()
            findings += keyFindings(privateKeysFrom(companionBlocks), chainCerts, chain.leaf, keyFile = companion.fileName) { anchor.block }
        } else if (keys.isNotEmpty() && chainCerts.isNotEmpty()) {
            val certFile = if (certs.isNotEmpty()) null else companion?.fileName
            findings += keyFindings(keys, chainCerts, chain.leaf, certFile = certFile) { it.block }
        }

        if (certs.isEmpty()) return BundleReview(findings)

        var reorderedText: String? = null
        val ordered = chain.ordered
        if (ordered != null && ordered.indices.any { ordered[it] !== certs[it] }) {
            val misplaced = certs.indices.firstOrNull { certs[it] !== ordered[it] }?.let { certs[it] } ?: certs.first()
            findings += finding(
                BundleFindingCode.CHAIN_ORDER,
                BundleSeverity.WARNING,
                "Certificate chain is out of order: expected leaf → intermediates → root " +
                    "(${ordered.joinToString(" → ") { it.label }}). " +
                    "Each certificate must be followed by the certificate that signed it.",
                misplaced.block,
            )
            reorderedText = rewriteCertificateOrder(text, blocks, certs, ordered)
        }

        // Only an end-entity at the top of the path means an intermediate is missing. An intermediate CA whose
        // root is absent is the normal server configuration (roots come from the client's trust store).
        val top = chain.path.lastOrNull()
        if (top != null && !top.isCA && !top.selfSigned && blocks.size > 1) {
            findings += finding(
                BundleFindingCode.MISSING_ISSUER,
                BundleSeverity.INFO,
                "No issuer certificate for \"${top.label}\" in this file (issuer: ${top.x509.issuerX500Principal.name}). " +
                    "Servers usually need to send the intermediate certificate after the leaf; ignore this if it lives in another file.",
                top.block,
            )
        }

        return BundleReview(findings, reorderedText)
    }

    private fun locateBlocks(text: String): List<PemBlock> = PEM_BLOCK.findAll(text).map { match ->
        val type = match.groupValues[1]
        PemBlock(type, match.groupValues[2], match.range.first, match.range.last + 1, match.range.first + "-----BEGIN $type-----".length)
    }.toList()

    private fun certificatesFrom(blocks: List<PemBlock>): List<ReviewCert> {
        val factory = CertificateFactory.getInstance("X.509")
        return blocks.filter { it.type == "CERTIFICATE" }.take(MAX_CERTIFICATES).mapNotNull { block ->
            try {
                val x509 = factory.generateCertificate(ByteArrayInputStream(decodeBody(block.body))) as X509Certificate
                ReviewCert(block, x509)
            } catch (e: Exception) {
                // Parse errors are reported by the viewer.
                null
            }
        }
    }

    private fun privateKeysFrom(blocks: List<PemBlock>): List<ReviewKey> =
        blocks.filter { PRIVATE_KEY_TYPE.containsMatchIn(it.type) }.mapNotNull { block ->
            if (block.type == "ENCRYPTED PRIVATE KEY" || block.body.contains("Proc-Type: 4,ENCRYPTED")) {
                ReviewKey(block, encrypted = true, spkiSha256 = null)
            } else {
                val spki = try {
                    PrivateKeys.publicKeySpki(block.type, decodeBody(block.body))
                } catch (e: Exception) {
                    null
                }
                spki?.let { ReviewKey(block, encrypted = false, spkiSha256 = sha256(it)) }
            }
        }

    private fun buildChain(certs: List<ReviewCert>): Chain {
        if (certs.isEmpty()) return Chain(null, emptyList(), null)
        val issuerOf = certs.mapNotNull { child ->
            certs.firstOrNull { candidate -> candidate !== child && issuedBy(child.x509, candidate.x509) }?.let { child to it }
        }.toMap()
        val issuers = issuerOf.values.toSet()
        val notIssuers = certs.filter { it !in issuers }
        val candidates = notIssuers.filter { !it.isCA }.ifEmpty { notIssuers }
        if (candidates.size != 1) return Chain(null, emptyList(), null)

        val leaf = candidates.single()
        val path = mutableListOf<ReviewCert>()
        var cert: ReviewCert? = leaf
        while (cert != null && cert !in path) {
            path += cert
            cert = issuerOf[cert]
        }
        return Chain(leaf, path, path.takeIf { it.size == certs.size })
    }

    private fun keyFindings(
        keys: List<ReviewKey>,
        certs: List<ReviewCert>,
        leaf: ReviewCert?,
        keyFile: String? = null,
        certFile: String? = null,
        locate: (ReviewKey) -> PemBlock,
    ): List<BundleFinding> {
        val target = leaf ?: certs.singleOrNull()
        val keyLabel = "Private key" + (keyFile?.let { " in $it" } ?: "")
        val certSuffix = certFile?.let { " in $it" } ?: ""
        return keys.mapNotNull { key ->
            if (key.encrypted) {
                return@mapNotNull finding(
                    BundleFindingCode.KEY_ENCRYPTED,
                    BundleSeverity.INFO,
                    "$keyLabel is encrypted; CertView cannot verify that it matches the certificate without decrypting it and does not ask for key passwords.",
                    locate(key),
                )
            }
            val fingerprint = key.spkiSha256 ?: return@mapNotNull null
            val matched = certs.firstOrNull { MessageDigest.isEqual(it.spkiSha256, fingerprint) }
            if (if (target != null) target === matched else matched != null) return@mapNotNull null
            val expected = target?.let { "certificate \"${it.label}\"$certSuffix" } ?: "any certificate$certSuffix"
            val hint = matched?.let { " It matches \"${it.label}\" instead." } ?: ""
            finding(
                BundleFindingCode.KEY_MISMATCH,
                BundleSeverity.ERROR,
                "$keyLabel does not match $expected: the public keys (SPKI) differ. Servers reject this pair with \"key values mismatch\".$hint",
                locate(key),
            )
        }
    }

    /**
     * Rewrites only the certificate segments. A segment is a certificate block plus any explanatory text
     * between the previous block and it (for example `openssl s_client -showcerts` headers), so that text
     * travels with its certificate. Key blocks, separators and trailing text stay where they are.
     */
    private fun rewriteCertificateOrder(text: String, blocks: List<PemBlock>, fileOrder: List<ReviewCert>, expected: List<ReviewCert>): String {
        val bodyStart = if (text.startsWith("﻿")) 1 else 0
        val segments = blocks.mapIndexed { index, block ->
            val start = if (index == 0) bodyStart else afterLineBreak(text, blocks[index - 1].end)
            block to (minOf(start, block.start) until block.end)
        }.toMap()
        val replacements = fileOrder.indices.associate { fileOrder[it].block to expected[it].block }

        val result = StringBuilder(text.length).append(text, 0, bodyStart)
        var cursor = bodyStart
        for (block in blocks) {
            val segment = segments.getValue(block)
            result.append(text, cursor, segment.first)
            val source = segments.getValue(replacements[block] ?: block)
            result.append(text, source.first, source.last + 1)
            cursor = segment.last + 1
        }
        return result.append(text, cursor, text.length).toString()
    }

    private fun afterLineBreak(text: String, offset: Int): Int = when {
        text.startsWith("\r\n", offset) -> offset + 2
        text.startsWith("\n", offset) -> offset + 1
        else -> offset
    }

    private fun finding(code: BundleFindingCode, severity: BundleSeverity, message: String, block: PemBlock) =
        BundleFinding(code, severity, message, block.start, block.headerEnd)

    // RFC 1421 headers (Proc-Type, DEK-Info) precede a blank line; they are not part of the base64 body.
    private fun decodeBody(body: String): ByteArray =
        Base64.getMimeDecoder().decode(body.lineSequence().filterNot { ':' in it }.joinToString(""))

    /** Issuer name matches the child's issuer field and the issuer's public key verifies the child's signature. */
    private fun issuedBy(child: X509Certificate, issuer: X509Certificate): Boolean =
        child.issuerX500Principal == issuer.subjectX500Principal &&
            runCatching { child.verify(issuer.publicKey) }.isSuccess

    private fun commonName(cert: X509Certificate): String? = runCatching {
        LdapName(cert.subjectX500Principal.name).rdns.lastOrNull { it.type.equals("CN", ignoreCase = true) }?.value?.toString()
    }.getOrNull()

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
}

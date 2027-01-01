package com.architect.certviewer.model

import java.io.File
import java.math.BigInteger
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.time.Instant

/** [index] is the certificate of the chain the finding belongs to: the P-256 CA itself, or the one it issued when the CA is a root outside the chain. [isRoot] when the chain ends at it. */
data class P256CaDependency(val index: Int, val caName: String, val inChain: Boolean, val isRoot: Boolean)

/**
 * Chrome Root Program, CCADB public list, 2026-12-04: from 2027-03-15 (Chrome 164) Chrome rejects TLS
 * certificates chaining to a Chrome Root Store root if any CA certificate in the chain, root or subordinate,
 * has an ECDSA P-256 key, whenever the certificate was issued. Subscriber (leaf) keys are not affected.
 * Microsoft Edge applies the same rule from the same date (Microsoft Edge blog, 2026-12-04).
 */
object ChromeP256 {
    val ENFORCEMENT: Instant = Instant.parse("2027-03-15T00:00:00Z")
    /** Microsoft Trusted Root Program, 2026-12-04: Windows removes trust in ECDSA P-256 roots. Intermediates are not affected. */
    val WINDOWS_ROOT_REMOVAL: Instant = Instant.parse("2027-02-23T00:00:00Z")
    const val STATUS = "P-256 CA (Chrome 164)"

    private val P256_PRIME = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
    private val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

    /** The public roots of the JDK the IDE runs on (`lib/security/cacerts`), an approximation of the Chrome Root Store. */
    val bundledRoots: List<X509Certificate> by lazy {
        runCatching {
            val store = KeyStore.getInstance(File(System.getProperty("java.home"), "lib/security/cacerts"), null as CharArray?)
            store.aliases().toList().mapNotNull { store.getCertificate(it) as? X509Certificate }
        }.getOrDefault(emptyList())
    }

    /**
     * P-256 CA certificates that publicly-trusted certificates of [chain] rely on. Public means the signature-verified
     * issuer path ends at one of [anchors]; private PKIs, including the Local Development CA, never reach them.
     * Roots of a pure trust bundle are not reported: only CAs that something in the chain goes through, or subordinate CAs.
     */
    fun dependencies(chain: List<X509Certificate>, anchors: List<X509Certificate> = bundledRoots): List<P256CaDependency> {
        val anchorSet = anchors.toSet()
        val found = LinkedHashMap<Pair<Int, X509Certificate>, P256CaDependency>()
        chain.forEachIndexed { startIndex, start ->
            if (start in anchorSet) return@forEachIndexed
            val path = mutableListOf<Pair<X509Certificate, Int?>>(start to startIndex)
            val seen = mutableSetOf(start)
            var current = start
            var anchored = false
            while (true) {
                val root = anchors.firstOrNull { current.isIssuedBy(it) }
                if (root != null) {
                    if (root !in seen) path += root to null
                    anchored = true
                    break
                }
                val nextIndex = chain.indices.firstOrNull { chain[it] !in seen && current.isIssuedBy(chain[it]) } ?: break
                current = chain[nextIndex]
                seen += current
                path += current to nextIndex
            }
            if (!anchored) return@forEachIndexed
            path.forEachIndexed { position, (cert, index) ->
                if ((position == 0 && cert.basicConstraints < 0) || !isP256(cert)) return@forEachIndexed
                val owner = index ?: requireNotNull(path[position - 1].second)
                found.getOrPut(owner to cert) { P256CaDependency(owner, Validity.label(cert), index != null, cert in anchorSet) }
            }
        }
        return found.values.sortedBy { it.index }
    }

    fun enforced(dependency: P256CaDependency, now: Instant): Boolean = now >= if (dependency.isRoot) WINDOWS_ROOT_REMOVAL else ENFORCEMENT

    fun message(dependency: P256CaDependency, now: Instant = Instant.now()): String {
        val subject = if (dependency.inChain) "This CA certificate has" else "Issuing root \"${dependency.caName}\" has"
        val windows = if (dependency.isRoot) "Windows ${if (now >= WINDOWS_ROOT_REMOVAL) "stopped" else "stops"} trusting P-256 roots on 2027-02-23, and " else ""
        return "$subject an ECDSA P-256 key: $windows${if (now >= ENFORCEMENT) "since" else "from"} 2027-03-15 Chrome 164 and Microsoft Edge reject publicly-trusted chains " +
            "that include a P-256 CA, including certificates already issued. Reissue from a CA chain without P-256 keys (P-384 or RSA 3072+)."
    }

    private fun isP256(cert: X509Certificate): Boolean {
        val params = (cert.publicKey as? ECPublicKey)?.params ?: return false
        return params.order == P256_ORDER && (params.curve.field as? ECFieldFp)?.p == P256_PRIME
    }
}

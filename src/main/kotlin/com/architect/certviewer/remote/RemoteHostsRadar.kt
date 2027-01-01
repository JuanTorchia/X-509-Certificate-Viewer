package com.architect.certviewer.remote

import com.architect.certviewer.model.ChromeP256
import com.architect.certviewer.model.Validity
import com.architect.certviewer.model.readableName
import com.architect.certviewer.radar.RadarRules
import java.net.Proxy
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.concurrent.Executors

data class RemoteHostResult(
    val entry: RemoteHostEntry,
    val subject: String,
    val issuer: String,
    val daysToExpiry: Long?,
    val statuses: List<String>,
    val error: String? = null,
) {
    val urgency: Int get() = when {
        error != null -> 0
        "expired" in statuses -> 0
        "expires <30 days" in statuses -> 1
        "hostname mismatch" in statuses -> 2
        "incomplete chain" in statuses || "untrusted" in statuses -> 3
        ChromeP256.STATUS in statuses -> 3
        "self-signed" in statuses -> 4
        "weak key" in statuses -> 5
        else -> 9
    }
}

object RemoteHostRules {
    fun assess(entry: RemoteHostEntry, chain: FetchedChain, now: Instant = Instant.now(), anchors: List<X509Certificate> = ChromeP256.bundledRoots): RemoteHostResult {
        val leaf = chain.certificates.first()
        val last = chain.certificates.last()
        val days = Duration.between(now, leaf.notAfter.toInstant()).toDays()
        val expired = leaf.notAfter.toInstant() < now
        val selfSigned = isSelfSigned(leaf)
        val statuses = buildList {
            if (expired) add("expired") else if (days < 30) add("expires <30 days")
            if (!chain.hostname.matches) add("hostname mismatch")
            if (!chain.trust.trusted) {
                if (last.issuerX500Principal != last.subjectX500Principal) add("incomplete chain")
                // An expired or self-signed leaf already explains why validation failed.
                else if (!selfSigned && !expired) add("untrusted")
            }
            if (selfSigned) add("self-signed")
            if (ChromeP256.dependencies(chain.certificates, anchors).isNotEmpty()) add(ChromeP256.STATUS)
            if (RadarRules.weakKey(leaf) != null) add("weak key")
            if (isEmpty()) add("OK")
        }
        return RemoteHostResult(entry, Validity.label(leaf), leaf.issuerX500Principal.readableName, days, statuses)
    }

    private fun isSelfSigned(cert: X509Certificate): Boolean =
        cert.subjectX500Principal == cert.issuerX500Principal && runCatching { cert.verify(cert.publicKey) }.isSuccess
}

object RemoteHostsScanner {
    const val PARALLEL_LIMIT = 4
    const val TIMEOUT_MS = 10_000

    fun scan(entries: List<RemoteHostEntry>): List<RemoteHostResult> {
        val pool = Executors.newFixedThreadPool(PARALLEL_LIMIT) { runnable -> Thread(runnable, "CertView remote host scan").apply { isDaemon = true } }
        return try {
            entries.map { entry ->
                pool.submit<RemoteHostResult> {
                    runCatching {
                        // Direct TLS only: the radar never emits proxy CONNECT or application-protocol bytes.
                        TlsChainFetcher.fetch(entry.target, entry.sni, FetchedChains.trustSources(), Proxy.NO_PROXY, TIMEOUT_MS)
                    }.fold(
                        onSuccess = { RemoteHostRules.assess(entry, it) },
                        onFailure = { RemoteHostResult(entry, "—", "—", null, listOf("scan failed"), it.message ?: it.javaClass.simpleName) },
                    )
                }
            }.map { it.get() }.sortedWith(compareBy(RemoteHostResult::urgency, { it.daysToExpiry ?: Long.MAX_VALUE }, { it.entry.target.display }))
        } finally {
            pool.shutdownNow()
        }
    }
}

package com.architect.certviewer.remote

import java.net.InetAddress
import java.security.cert.X509Certificate

/** [matchedEntry] is the SAN entry that matched, such as `DNS:*.example.com`; [entries] lists every DNS and IP SAN. */
data class HostnameVerdict(val name: String, val matchedEntry: String?, val entries: List<String>) {
    val matches: Boolean get() = matchedEntry != null
}

/**
 * RFC 6125 matching as browsers apply it: only the Subject Alternative Names count (the subject CN is ignored),
 * a wildcard stands for exactly one whole left-most label, and an IP address matches only an IP SAN.
 */
object HostnameMatch {
    private const val DNS = 2
    private const val IP = 7

    fun check(certificate: X509Certificate, name: String): HostnameVerdict {
        val sans = certificate.subjectAlternativeNames.orEmpty().mapNotNull { entry ->
            val type = entry[0] as Int
            val value = entry[1] as? String ?: return@mapNotNull null
            if (type == DNS || type == IP) type to value else null
        }
        val entries = sans.map { (type, value) -> (if (type == DNS) "DNS:" else "IP:") + value }
        val matched = sans.indexOfFirst { (type, value) ->
            if (HostTarget.isIpLiteral(name)) type == IP && sameAddress(name, value) else type == DNS && dnsMatches(name, value)
        }
        return HostnameVerdict(name, entries.getOrNull(matched), entries)
    }

    fun dnsMatches(host: String, pattern: String): Boolean {
        val name = HostTarget.toAscii(host).lowercase().removeSuffix(".")
        val san = pattern.lowercase().removeSuffix(".")
        if (!san.startsWith("*.")) return name == san
        val suffix = san.substring(1)
        // "*.com" style wildcards are never valid, and the wildcard must cover exactly one label.
        if (suffix.count { it == '.' } < 2) return false
        return name.endsWith(suffix) && name.length > suffix.length && '.' !in name.substring(0, name.length - suffix.length)
    }

    // Both sides are literals, so InetAddress parses them without a DNS lookup.
    private fun sameAddress(a: String, b: String): Boolean = runCatching {
        InetAddress.getByName(a.removeSurrounding("[", "]")) == InetAddress.getByName(b)
    }.getOrDefault(false)
}

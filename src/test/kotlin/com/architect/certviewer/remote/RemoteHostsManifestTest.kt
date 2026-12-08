package com.architect.certviewer.remote

import com.architect.certviewer.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Duration
import java.time.Instant

class RemoteHostsManifestTest {
    @Test
    fun parsesShorthandObjectsAndComments() {
        val manifest = RemoteHostsManifestParser.parse("""
            # production endpoints
            hosts:
              - example.com:443 # primary
              - host: 127.0.0.1
                port: 8443
                sni: api.example.test
                label: API
        """.trimIndent())
        assertTrue(manifest.problems.toString(), manifest.problems.isEmpty())
        assertEquals(listOf("example.com:443", "127.0.0.1:8443"), manifest.entries.map { it.target.display })
        assertEquals("api.example.test", manifest.entries[1].sni)
        assertEquals("API", manifest.entries[1].label)
    }

    @Test
    fun reportsBadEntries() {
        val manifest = RemoteHostsManifestParser.parse("hosts:\n  - host: example.com\n    port: 70000\n  - label: missing")
        assertEquals(2, manifest.problems.size)
    }

    @Test
    fun assessesRemoteProblemsInUrgencyOrder() {
        val now = Instant.now()
        val key = TestPki.rsa(1024)
        val cert = TestPki.certificate("wrong.example", key = key, notAfter = now.plus(Duration.ofDays(5)))
        val entry = RemoteHostEntry(HostTarget("example.com", 443), null, null, 1)
        val chain = FetchedChain(entry.target, "example.com", listOf(cert), "TLSv1.3", "test", TrustVerdict(null, "untrusted"), HostnameVerdict("example.com", null, emptyList()), null)
        val result = RemoteHostRules.assess(entry, chain, now)
        assertEquals(listOf("expires <30 days", "hostname mismatch", "self-signed", "weak key"), result.statuses)
        assertEquals(1, result.urgency)
    }
}

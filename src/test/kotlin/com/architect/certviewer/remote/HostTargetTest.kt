package com.architect.certviewer.remote

import com.architect.certviewer.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HostTargetTest {
    @Test
    fun parsesHostPortAndPastedUrls() {
        assertEquals(HostTarget("example.com", 443), HostTarget.parse("example.com"))
        assertEquals(HostTarget("example.com", 8443), HostTarget.parse(" example.com:8443 "))
        assertEquals(HostTarget("example.com", 443), HostTarget.parse("https://example.com/path?q=1"))
        assertEquals(HostTarget("example.com", 9443), HostTarget.parse("https://user@example.com:9443/"))
        assertEquals(HostTarget("2001:db8::1", 8443), HostTarget.parse("[2001:db8::1]:8443"))
        assertEquals(HostTarget("::1", 443), HostTarget.parse("::1"))
        assertEquals(HostTarget("10.0.0.1", 636), HostTarget.parse("10.0.0.1:636"))
    }

    @Test
    fun rejectsInvalidInputWithAClearMessage() {
        assertEquals("\"70000\" is not a valid port (1-65535)", assertThrows(IllegalArgumentException::class.java) { HostTarget.parse("example.com:70000") }.message)
        assertThrows(IllegalArgumentException::class.java) { HostTarget.parse("") }
        assertThrows(IllegalArgumentException::class.java) { HostTarget.parse("exa mple.com") }
        assertThrows(IllegalArgumentException::class.java) { HostTarget.parse(":443") }
        assertThrows(IllegalArgumentException::class.java) { HostTarget.parse("[::1") }
    }

    @Test
    fun acceptsInternationalizedNamesAndKeepsThemReadable() {
        val target = HostTarget.parse("https://bücher.de:8443/")
        assertEquals("bücher.de:8443", target.display)
        assertEquals("bücher.de-8443", target.fileBaseName)
        assertEquals("españa.example:443", HostTarget.parse("españa.example.").display)
        assertEquals("xn--bcher-kva.de:443", HostTarget.parse("xn--bcher-kva.de").display)
    }

    @Test
    fun rejectsInvalidInternationalizedNames() {
        for (name in listOf("bü cher.de", "bücher..de", "${"ü".repeat(64)}.de")) {
            val message = assertThrows(name, IllegalArgumentException::class.java) { HostTarget.parse(name) }.message
            assertEquals("\"$name\" is not a valid host name or IP address", message)
        }
    }

    @Test
    fun rejectsCharactersThatWouldResolveToAnotherDomain() {
        for (name in listOf("straße.de", "σας.gr", "a\u200Db.example")) {
            val message = assertThrows(name, IllegalArgumentException::class.java) { HostTarget.parse(name) }.message!!
            assertTrue(message, message.contains("xn--"))
        }
    }

    @Test
    fun displaysAndNamesFiles() {
        assertEquals("[2001:db8::1]:443", HostTarget("2001:db8::1", 443).display)
        assertEquals("2001_db8__1-443", HostTarget("2001:db8::1", 443).fileBaseName)
        assertEquals("example.com-8443", HostTarget("example.com", 8443).fileBaseName)
    }
}

class HostnameMatchTest {
    @Test
    fun wildcardCoversExactlyOneLabel() {
        assertTrue(HostnameMatch.dnsMatches("api.example.com", "*.example.com"))
        assertTrue(HostnameMatch.dnsMatches("API.Example.com.", "*.example.com"))
        assertFalse(HostnameMatch.dnsMatches("example.com", "*.example.com"))
        assertFalse(HostnameMatch.dnsMatches("a.b.example.com", "*.example.com"))
        assertFalse(HostnameMatch.dnsMatches("example.com", "*.com"))
        assertTrue(HostnameMatch.dnsMatches("example.com", "EXAMPLE.com"))
    }

    @Test
    fun matchesInternationalizedNamesAgainstPunycodeEntries() {
        assertTrue(HostnameMatch.dnsMatches("bücher.de", "xn--bcher-kva.de"))
        assertTrue(HostnameMatch.dnsMatches("BÜCHER.de.", "XN--BCHER-KVA.de"))
        assertTrue(HostnameMatch.dnsMatches("shop.bücher.de", "*.xn--bcher-kva.de"))
        assertTrue(HostnameMatch.dnsMatches("bücher.example.com", "*.example.com"))
        assertFalse(HostnameMatch.dnsMatches("bücher.de", "bucher.de"))

        val verdict = HostnameMatch.check(TestPki.certificate("svc", sans = listOf("DNS:xn--bcher-kva.de")), "bücher.de")
        assertEquals("bücher.de", verdict.name)
        assertEquals("DNS:xn--bcher-kva.de", verdict.matchedEntry)
    }

    @Test
    fun ignoresTheSubjectCommonName() {
        val certificate = TestPki.certificate("legacy.example.com")
        val verdict = HostnameMatch.check(certificate, "legacy.example.com")
        assertFalse(verdict.matches)
        assertTrue(verdict.entries.isEmpty())
    }

    @Test
    fun matchesIpAddressesOnlyAgainstIpEntries() {
        val certificate = TestPki.certificate("svc", sans = listOf("DNS:10.0.0.5", "IP:10.0.0.6", "IP:2001:db8::1"))
        assertNull(HostnameMatch.check(certificate, "10.0.0.5").matchedEntry)
        assertEquals("IP:10.0.0.6", HostnameMatch.check(certificate, "10.0.0.6").matchedEntry)
        assertTrue(HostnameMatch.check(certificate, "2001:db8:0::1").matches)
    }
}

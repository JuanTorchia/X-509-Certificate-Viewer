package com.architect.certviewer.remote

import java.net.IDN

/** A TLS endpoint typed by the user: `host`, `host:port`, `[v6]:port` or a pasted `https://host:port/path` URL. */
data class HostTarget(val host: String, val port: Int) {
    /** The name for DNS, SNI and proxies: internationalized labels in punycode (`xn--`). */
    val asciiHost: String get() = toAscii(host)

    /** `host:port`, with brackets around an IPv6 literal. */
    val display: String get() = "${if (':' in host) "[$host]" else host}:$port"

    /** A file name for the fetched chain, such as `example.com-443.pem`. */
    val fileBaseName: String get() = "${host.replace(UNSAFE_FILE_CHARS, "_")}-$port"

    companion object {
        const val DEFAULT_PORT = 443

        private val UNSAFE_FILE_CHARS = Regex("[^\\p{L}\\p{M}\\p{N}._-]")
        private val HOST_NAME = Regex("^[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*\\.?$")
        // java.net.IDN implements IDNA 2003, which rewrites or drops these characters and so names a different domain
        // than browsers do (IDNA 2008): straße.de would become strasse.de.
        private val IDNA_DEVIATIONS = Regex("[ßẞς\\u200C\\u200D]")
        private val IPV6 = Regex("^[0-9A-Fa-f:.]+(%[A-Za-z0-9]+)?$")

        /** Throws [IllegalArgumentException] with a message fit for the user. */
        fun parse(input: String): HostTarget {
            var text = input.trim()
            require(text.isNotEmpty()) { "Enter a host name, for example example.com or example.com:8443" }
            text = text.substringAfter("://").substringBefore('/').substringBefore('?').substringAfterLast('@')

            val (host, portText) = when {
                text.startsWith("[") -> {
                    val end = text.indexOf(']')
                    require(end > 0) { "Missing ] after the IPv6 address" }
                    val rest = text.substring(end + 1)
                    require(rest.isEmpty() || rest.startsWith(":")) { "Unexpected text after the IPv6 address" }
                    text.substring(1, end) to rest.removePrefix(":").ifEmpty { null }
                }
                text.count { it == ':' } > 1 -> text to null
                ':' in text -> text.substringBefore(':') to text.substringAfter(':')
                else -> text to null
            }
            require(host.isNotEmpty()) { "Enter a host name before the port" }
            require(!IDNA_DEVIATIONS.containsMatchIn(host)) { "\"$host\" contains a character that cannot be converted reliably; enter the name in its xn-- form" }
            require(if (':' in host) IPV6.matches(host) else isHostName(host)) { "\"$host\" is not a valid host name or IP address" }
            val port = portText?.let { parsePort(it) } ?: DEFAULT_PORT
            return HostTarget(host.removeSuffix("."), port)
        }

        fun toAscii(name: String): String = IDN.toASCII(name)

        private fun isHostName(name: String): Boolean = runCatching { HOST_NAME.matches(toAscii(name)) }.getOrDefault(false)

        private fun parsePort(text: String): Int {
            val port = text.toIntOrNull()
            require(port != null && port in 1..65535) { "\"$text\" is not a valid port (1-65535)" }
            return port
        }

        /** Server names sent in SNI must be host names; IP literals are not allowed there. */
        fun isIpLiteral(name: String): Boolean = ':' in name || IPV4.matches(name)

        private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    }
}

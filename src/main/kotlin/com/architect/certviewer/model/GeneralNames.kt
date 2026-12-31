package com.architect.certviewer.model

import com.architect.certviewer.asn1.Der
import com.architect.certviewer.asn1.DerElement
import java.net.InetAddress
import java.nio.charset.Charset
import javax.security.auth.x500.X500Principal

/** Labels for the RFC 5280 GeneralNames of a subject alternative name. A name that cannot be decoded is shown as DER, never dropped. */
object GeneralNames {
    /** [extensionValue] is the content of the extension: a SEQUENCE OF GeneralName. */
    fun describe(extensionValue: ByteArray): List<String> = Der.parse(extensionValue).children().map(::describe)

    private fun describe(name: DerElement): String = runCatching {
        when (name.takeIf { it.tagClass == Der.CONTEXT }?.tagNumber) {
            0 -> "otherName: ${otherName(name)}"
            1 -> "email: ${text(name)}"
            2 -> "DNS: ${text(name)}"
            4 -> "DirName: ${X500Principal(name.children().single().encoded).name.ifEmpty { "(empty)" }}"
            6 -> "URI: ${text(name)}"
            7 -> "IP: ${InetAddress.getByAddress(name.content).hostAddress}"
            8 -> "RID: ${name.oid()}"
            else -> null
        }
    }.getOrNull() ?: "unknown: ${hex(name)}"

    /** OtherName ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY } */
    private fun otherName(name: DerElement): String {
        val (type, wrapper) = name.children()
        val oid = type.oid()
        val value = wrapper.children().single()
        val label = OTHER_NAMES[oid]?.let { "$it ($oid)" } ?: oid
        return "$label: ${STRING_CHARSETS[value.tag]?.let { String(value.content, it) } ?: hex(value)}"
    }

    private fun text(name: DerElement) = String(name.content, Charsets.US_ASCII)

    private fun hex(element: DerElement) = "DER:" + element.encoded.joinToString("") { "%02X".format(it) }

    private val OTHER_NAMES = mapOf(
        "1.3.6.1.4.1.311.20.2.3" to "UPN",
        "1.3.6.1.4.1.311.25.1" to "NTDS Replication",
        "1.3.6.1.5.2.2" to "KRB5PrincipalName",
        "1.3.6.1.5.5.7.8.9" to "SmtpUTF8Mailbox",
    )

    private val STRING_CHARSETS: Map<Int, Charset> = mapOf(
        Der.UTF8_STRING to Charsets.UTF_8,
        0x12 to Charsets.US_ASCII, // NumericString
        Der.PRINTABLE_STRING to Charsets.US_ASCII,
        Der.IA5_STRING to Charsets.US_ASCII,
        0x1A to Charsets.US_ASCII, // VisibleString
        0x1B to Charsets.US_ASCII, // GeneralString
        0x1C to Charsets.UTF_32BE, // UniversalString
        Der.BMP_STRING to Charsets.UTF_16BE,
    )
}

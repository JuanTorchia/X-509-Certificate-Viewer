package com.architect.certviewer.model

import com.architect.certviewer.asn1.Der
import com.architect.certviewer.asn1.DerElement
import java.nio.charset.Charset
import javax.naming.ldap.Rdn
import javax.security.auth.x500.X500Principal

/**
 * The name in RFC 2253 order and escaping with every text value readable. [X500Principal.getName] writes the value of
 * any attribute outside its nine keywords, such as serialNumber or emailAddress, as hexadecimal DER.
 */
val X500Principal.readableName: String
    get() = Der.parse(encoded).children().asReversed().joinToString(",") { rdn ->
        rdn.children().joinToString("+") { attribute ->
            val (type, value) = attribute.children()
            val oid = type.oid()
            "${ATTRIBUTE_KEYWORDS[oid] ?: oid}=${Asn1Strings.decode(value)?.let(Rdn::escapeValue) ?: "#${value.hex()}"}"
        }
    }

/** The most specific (last) common name, also when it shares a multi-valued RDN with another attribute. */
val X500Principal.commonName: String?
    get() = Der.parse(encoded).children().flatMap { it.children() }.map { it.children() }
        .lastOrNull { (type, _) -> type.oid() == COMMON_NAME }
        ?.let { (_, value) -> Asn1Strings.decode(value) }

private const val COMMON_NAME = "2.5.4.3"

private val ATTRIBUTE_KEYWORDS = mapOf(
    COMMON_NAME to "CN",
    "2.5.4.4" to "surname",
    "2.5.4.5" to "serialNumber",
    "2.5.4.6" to "C",
    "2.5.4.7" to "L",
    "2.5.4.8" to "ST",
    "2.5.4.9" to "STREET",
    "2.5.4.10" to "O",
    "2.5.4.11" to "OU",
    "2.5.4.12" to "title",
    "2.5.4.13" to "description",
    "2.5.4.15" to "businessCategory",
    "2.5.4.16" to "postalAddress",
    "2.5.4.17" to "postalCode",
    "2.5.4.18" to "postOfficeBox",
    "2.5.4.20" to "telephoneNumber",
    "2.5.4.41" to "name",
    "2.5.4.42" to "givenName",
    "2.5.4.43" to "initials",
    "2.5.4.44" to "generationQualifier",
    "2.5.4.45" to "x500UniqueIdentifier",
    "2.5.4.46" to "dnQualifier",
    "2.5.4.65" to "pseudonym",
    "2.5.4.97" to "organizationIdentifier",
    "0.9.2342.19200300.100.1.1" to "UID",
    "0.9.2342.19200300.100.1.3" to "mail",
    "0.9.2342.19200300.100.1.25" to "DC",
    "1.2.840.113549.1.9.1" to "emailAddress",
    "1.2.840.113549.1.9.2" to "unstructuredName",
    "1.2.840.113549.1.9.8" to "unstructuredAddress",
    "1.3.6.1.4.1.311.60.2.1.1" to "jurisdictionL",
    "1.3.6.1.4.1.311.60.2.1.2" to "jurisdictionST",
    "1.3.6.1.4.1.311.60.2.1.3" to "jurisdictionC",
)

internal fun DerElement.hex(): String = encoded.joinToString("") { "%02X".format(it) }

internal object Asn1Strings {
    private val CHARSETS: Map<Int, Charset> = mapOf(
        Der.UTF8_STRING to Charsets.UTF_8,
        0x12 to Charsets.US_ASCII, // NumericString
        Der.PRINTABLE_STRING to Charsets.US_ASCII,
        Der.T61_STRING to Charsets.ISO_8859_1, // Latin-1 in practice
        Der.IA5_STRING to Charsets.US_ASCII,
        0x1A to Charsets.US_ASCII, // VisibleString
        0x1B to Charsets.US_ASCII, // GeneralString
        0x1C to Charsets.UTF_32BE, // UniversalString
        Der.BMP_STRING to Charsets.UTF_16BE,
    )

    /** The text of an ASN.1 string, or null for other types. */
    fun decode(value: DerElement): String? = CHARSETS[value.tag]?.let { String(value.content, it) }
}

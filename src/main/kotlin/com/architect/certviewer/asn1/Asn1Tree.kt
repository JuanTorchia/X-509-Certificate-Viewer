package com.architect.certviewer.asn1

data class Asn1Node(val label: String, val children: List<Asn1Node> = emptyList())

/** Renders DER as a tree of readable labels, in the spirit of `openssl asn1parse`. */
object Asn1Tree {
    const val MAX_NODES = 5_000
    private const val MAX_VALUE_BYTES = 20

    fun build(der: ByteArray): Asn1Node {
        val budget = intArrayOf(MAX_NODES)
        return node(Der.parse(der), budget)
    }

    private fun node(element: DerElement, budget: IntArray): Asn1Node {
        budget[0]--
        if (budget[0] < 0) return Asn1Node("… (truncated)")
        val name = tagName(element)
        if (element.constructed) {
            val children = element.children().map { node(it, budget) }
            return Asn1Node("$name (${children.size} ${if (children.size == 1) "element" else "elements"})", children)
        }
        if (element.tagClass == 0) {
            when (element.tag) {
                Der.OCTET_STRING -> encapsulated(element.content, budget)?.let { return Asn1Node("$name (${element.length} bytes, encapsulates)", listOf(it)) }
                Der.BIT_STRING -> if (element.length > 1 && element.content[0] == 0.toByte()) {
                    encapsulated(element.content.copyOfRange(1, element.length), budget)
                        ?.let { return Asn1Node("$name (${(element.length - 1) * 8} bits, encapsulates)", listOf(it)) }
                }
            }
        }
        return Asn1Node("$name ${value(element)}".trimEnd())
    }

    // Extensions and public keys hide nested DER inside OCTET and BIT STRINGs.
    private fun encapsulated(content: ByteArray, budget: IntArray): Asn1Node? {
        if (content.isEmpty() || (content[0].toInt() and 0xFF) !in setOf(Der.SEQUENCE, Der.SET)) return null
        return runCatching { Der.parse(content) }.getOrNull()?.let { node(it, budget) }
    }

    private fun tagName(element: DerElement): String = when {
        element.tagClass == Der.CONTEXT -> "[${element.tagNumber}]"
        element.tagClass != 0 -> "[${classLabel(element.tagClass)} ${element.tagNumber}]"
        else -> UNIVERSAL_NAMES[element.tag] ?: "UNIVERSAL ${element.tagNumber}"
    }

    private fun classLabel(tagClass: Int) = if (tagClass == 0x40) "APPLICATION" else "PRIVATE"

    private fun value(element: DerElement): String {
        val content = element.content
        if (element.tagClass != 0) return hex(content)
        return when (element.tag) {
            Der.BOOLEAN -> if (content.firstOrNull() == 0.toByte()) "FALSE" else "TRUE"
            Der.INTEGER, Der.ENUMERATED ->
                if (content.size <= 8) element.integer().toString() else "(${element.integer().bitLength()} bits) ${hex(content)}"
            Der.BIT_STRING -> "(${maxOf(0, (content.size - 1) * 8 - (content.firstOrNull()?.toInt() ?: 0))} bits) ${hex(content.drop(1).toByteArray())}"
            Der.OCTET_STRING -> "(${content.size} bytes) ${hex(content)}"
            Der.NULL -> ""
            Der.OID -> element.oid().let { oid -> Oids.name(oid)?.let { "$oid ($it)" } ?: oid }
            Der.UTF8_STRING, Der.PRINTABLE_STRING, Der.IA5_STRING, Der.T61_STRING, Der.UTC_TIME, Der.GENERALIZED_TIME, 0x1A ->
                String(content, Charsets.UTF_8)
            Der.BMP_STRING -> String(content, Charsets.UTF_16BE)
            else -> hex(content)
        }
    }

    private fun hex(bytes: ByteArray): String {
        val shown = bytes.take(MAX_VALUE_BYTES).joinToString(":") { "%02X".format(it) }
        return if (bytes.size > MAX_VALUE_BYTES) "$shown…" else shown
    }

    private val UNIVERSAL_NAMES = mapOf(
        Der.BOOLEAN to "BOOLEAN",
        Der.INTEGER to "INTEGER",
        Der.BIT_STRING to "BIT STRING",
        Der.OCTET_STRING to "OCTET STRING",
        Der.NULL to "NULL",
        Der.OID to "OBJECT IDENTIFIER",
        Der.ENUMERATED to "ENUMERATED",
        Der.UTF8_STRING to "UTF8String",
        Der.PRINTABLE_STRING to "PrintableString",
        Der.T61_STRING to "TeletexString",
        Der.IA5_STRING to "IA5String",
        Der.UTC_TIME to "UTCTime",
        Der.GENERALIZED_TIME to "GeneralizedTime",
        0x1A to "VisibleString",
        Der.BMP_STRING to "BMPString",
        Der.SEQUENCE to "SEQUENCE",
        Der.SET to "SET",
    )
}

object Oids {
    const val EXTENSION_REQUEST = "1.2.840.113549.1.9.14"
    const val SUBJECT_ALT_NAME = "2.5.29.17"

    private val SIGNATURE_ALGORITHMS = mapOf(
        "1.2.840.113549.1.1.4" to "MD5withRSA",
        "1.2.840.113549.1.1.5" to "SHA1withRSA",
        "1.2.840.113549.1.1.11" to "SHA256withRSA",
        "1.2.840.113549.1.1.12" to "SHA384withRSA",
        "1.2.840.113549.1.1.13" to "SHA512withRSA",
        "1.2.840.113549.1.1.10" to "RSASSA-PSS",
        "1.2.840.10045.4.1" to "SHA1withECDSA",
        "1.2.840.10045.4.3.2" to "SHA256withECDSA",
        "1.2.840.10045.4.3.3" to "SHA384withECDSA",
        "1.2.840.10045.4.3.4" to "SHA512withECDSA",
        "1.2.840.10040.4.3" to "SHA1withDSA",
        "2.16.840.1.101.3.4.3.2" to "SHA256withDSA",
        "1.3.101.112" to "Ed25519",
        "1.3.101.113" to "Ed448",
        // FIPS 204 ML-DSA and FIPS 205 SLH-DSA: the same OID names the signature and the public key.
        "2.16.840.1.101.3.4.3.17" to "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" to "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" to "ML-DSA-87",
        "2.16.840.1.101.3.4.3.20" to "SLH-DSA-SHA2-128s",
        "2.16.840.1.101.3.4.3.21" to "SLH-DSA-SHA2-128f",
        "2.16.840.1.101.3.4.3.22" to "SLH-DSA-SHA2-192s",
        "2.16.840.1.101.3.4.3.23" to "SLH-DSA-SHA2-192f",
        "2.16.840.1.101.3.4.3.24" to "SLH-DSA-SHA2-256s",
        "2.16.840.1.101.3.4.3.25" to "SLH-DSA-SHA2-256f",
        "2.16.840.1.101.3.4.3.26" to "SLH-DSA-SHAKE-128s",
        "2.16.840.1.101.3.4.3.27" to "SLH-DSA-SHAKE-128f",
        "2.16.840.1.101.3.4.3.28" to "SLH-DSA-SHAKE-192s",
        "2.16.840.1.101.3.4.3.29" to "SLH-DSA-SHAKE-192f",
        "2.16.840.1.101.3.4.3.30" to "SLH-DSA-SHAKE-256s",
        "2.16.840.1.101.3.4.3.31" to "SLH-DSA-SHAKE-256f",
    )

    private val NAMES = SIGNATURE_ALGORITHMS + mapOf(
        "1.2.840.113549.1.1.1" to "rsaEncryption",
        "1.2.840.10045.2.1" to "ecPublicKey",
        "1.2.840.10045.3.1.7" to "prime256v1",
        "1.3.132.0.34" to "secp384r1",
        "1.3.132.0.35" to "secp521r1",
        "1.2.840.10040.4.1" to "dsa",
        "1.3.101.110" to "X25519",
        "1.3.101.111" to "X448",
        "2.5.4.3" to "commonName",
        "2.5.4.5" to "serialNumber",
        "2.5.4.6" to "countryName",
        "2.5.4.7" to "localityName",
        "2.5.4.8" to "stateOrProvinceName",
        "2.5.4.10" to "organizationName",
        "2.5.4.11" to "organizationalUnitName",
        "1.2.840.113549.1.9.1" to "emailAddress",
        "0.9.2342.19200300.100.1.25" to "domainComponent",
        "2.5.29.14" to "subjectKeyIdentifier",
        "2.5.29.15" to "keyUsage",
        SUBJECT_ALT_NAME to "subjectAltName",
        "2.5.29.19" to "basicConstraints",
        "2.5.29.20" to "cRLNumber",
        "2.5.29.21" to "cRLReason",
        "2.5.29.31" to "cRLDistributionPoints",
        "2.5.29.32" to "certificatePolicies",
        "2.5.29.35" to "authorityKeyIdentifier",
        "2.5.29.37" to "extKeyUsage",
        "1.3.6.1.5.5.7.1.1" to "authorityInfoAccess",
        "1.3.6.1.4.1.11129.2.4.2" to "signedCertificateTimestampList",
        EXTENSION_REQUEST to "extensionRequest",
        "1.2.840.113549.1.7.1" to "data",
        "1.2.840.113549.1.7.2" to "signedData",
    )

    fun name(oid: String): String? = NAMES[oid]

    fun signatureAlgorithm(oid: String): String? = SIGNATURE_ALGORITHMS[oid]
}

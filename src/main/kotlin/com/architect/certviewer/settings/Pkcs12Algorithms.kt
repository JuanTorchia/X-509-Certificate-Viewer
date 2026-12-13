package com.architect.certviewer.settings

import com.architect.certviewer.asn1.Der
import com.architect.certviewer.asn1.DerElement
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.pkcs.Pfx

data class Pkcs12Algorithms(val encryption: List<String>, val mac: String?, val legacy: Boolean)

/** Reads PKCS#12 container algorithms without decrypting or exposing private-key bytes. */
object Pkcs12AlgorithmInspector {
    private const val PBES2 = "1.2.840.113549.1.5.13"
    private const val PKCS12_PBE_PREFIX = "1.2.840.113549.1.12.1."
    private val names = mapOf(
        "1.2.840.113549.1.12.1.3" to "3DES-CBC (PKCS#12 PBE/SHA-1)",
        "1.2.840.113549.1.12.1.6" to "RC2-40-CBC (PKCS#12 PBE/SHA-1)",
        "2.16.840.1.101.3.4.1.2" to "AES-128-CBC",
        "2.16.840.1.101.3.4.1.22" to "AES-192-CBC",
        "2.16.840.1.101.3.4.1.42" to "AES-256-CBC",
        "1.3.14.3.2.26" to "SHA-1",
        "2.16.840.1.101.3.4.2.1" to "SHA-256",
        "2.16.840.1.101.3.4.2.2" to "SHA-384",
        "2.16.840.1.101.3.4.2.3" to "SHA-512",
    )

    fun inspect(data: ByteArray): Pkcs12Algorithms? = inspectDer(data) ?: runCatching {
        val canonical = ASN1InputStream(data).use { input ->
            input.readObject()?.getEncoded(ASN1Encoding.DER) ?: return@runCatching null
        }
        inspectDer(canonical)
    }.getOrNull()

    private fun inspectDer(data: ByteArray): Pkcs12Algorithms? = runCatching {
        val root = Der.parse(data)
        val pfx = root.children()
        val macOid = pfx.getOrNull(2)
            ?.children()?.getOrNull(0)
            ?.children()?.getOrNull(0)
            ?.children()?.getOrNull(0)
            ?.takeIf { it.tag == Der.OID }
            ?.oid()
        val algorithms = linkedSetOf<String>()
        visit(root, algorithms)
        val encryption = algorithms.toList()
        val mac = if (macOid == Pkcs12Pbmac1.OID) pbmac1Name(data) else macOid?.let { names[it] ?: it }
        Pkcs12Algorithms(encryption, mac, encryption.any { it.contains("RC2-40") || it.contains("3DES") || it.contains("SHA-1") } || mac == "SHA-1")
    }.getOrNull()

    private fun pbmac1Name(data: ByteArray): String = runCatching {
        val params = Pkcs12Pbmac1.params(Pfx.getInstance(data).macData.mac.algorithmId)
        "PBMAC1 (PBKDF2-HMAC-${params.prf ?: "unknown"}, HMAC-${params.hmac ?: "unknown"})"
    }.getOrDefault("PBMAC1")

    private fun visit(element: DerElement, algorithms: MutableSet<String>) {
        if (element.constructed) {
            val children = runCatching { element.children() }.getOrDefault(emptyList())
            val oid = children.firstOrNull()?.takeIf { it.tag == Der.OID }?.let { runCatching { it.oid() }.getOrNull() }
            when {
                oid == PBES2 -> {
                    val cipherOid = children.getOrNull(1)?.children()?.getOrNull(1)?.children()?.getOrNull(0)
                        ?.takeIf { it.tag == Der.OID }?.oid()
                    if (cipherOid != null) algorithms += names[cipherOid] ?: cipherOid
                }
                oid?.startsWith(PKCS12_PBE_PREFIX) == true -> algorithms += names[oid] ?: oid
            }
            children.forEach { visit(it, algorithms) }
        } else if (element.tag == Der.OCTET_STRING) {
            runCatching { Der.parse(element.content) }.getOrNull()?.let { visit(it, algorithms) }
        }
    }
}

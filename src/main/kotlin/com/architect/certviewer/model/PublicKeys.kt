package com.architect.certviewer.model

import com.architect.certviewer.asn1.Der
import com.architect.certviewer.asn1.Oids
import java.security.KeyFactory
import java.security.PublicKey
import java.security.interfaces.DSAPublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.EdECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.interfaces.XECPublicKey
import java.security.spec.NamedParameterSpec
import java.security.spec.X509EncodedKeySpec

object PublicKeys {
    private val ALGORITHMS = listOf("RSA", "EC", "EdDSA", "XDH", "DSA", "RSASSA-PSS")

    /** Key size in bits, or null for algorithms that have no meaningful size (Ed25519, X25519). */
    fun bits(key: PublicKey): Int? = when (key) {
        is RSAPublicKey -> key.modulus.bitLength()
        is ECPublicKey -> key.params.order.bitLength()
        is DSAPublicKey -> key.params?.p?.bitLength()
        else -> if (key.algorithm == "EC") legacyCurveBits(key.encoded) else null
    }

    // Curves the JDK no longer implements (P-192, P-224) still parse, just not as ECPublicKey.
    private fun legacyCurveBits(spki: ByteArray?): Int? = runCatching {
        val algorithm = Der.parse(spki!!).children().first().children()
        LEGACY_CURVE_BITS[algorithm[1].oid()]
    }.getOrNull()

    private val LEGACY_CURVE_BITS = mapOf(
        "1.2.840.10045.3.1.1" to 192,
        "1.3.132.0.31" to 192,
        "1.3.132.0.32" to 224,
        "1.3.132.0.33" to 224,
    )

    fun describe(key: PublicKey): String = when (key) {
        is EdECPublicKey -> key.params.name
        is XECPublicKey -> (key.params as? NamedParameterSpec)?.name ?: key.algorithm
        else -> bits(key)?.let { "${key.algorithm} $it bits" } ?: spkiAlgorithmName(key.encoded) ?: key.algorithm
    }

    // ML-DSA and SLH-DSA keys carry their parameter set only in the SPKI OID; older runtimes report the raw OID as the algorithm.
    private fun spkiAlgorithmName(spki: ByteArray?): String? = runCatching {
        Oids.signatureAlgorithm(Der.parse(spki!!).children().first().children().first().oid())
    }.getOrNull()

    fun fromSpki(spki: ByteArray): PublicKey? = ALGORITHMS.firstNotNullOfOrNull { algorithm ->
        runCatching { KeyFactory.getInstance(algorithm).generatePublic(X509EncodedKeySpec(spki)) }.getOrNull()
    }
}

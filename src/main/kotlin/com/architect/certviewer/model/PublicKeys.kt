package com.architect.certviewer.model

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
        else -> null
    }

    fun describe(key: PublicKey): String = when (key) {
        is EdECPublicKey -> key.params.name
        is XECPublicKey -> (key.params as? NamedParameterSpec)?.name ?: key.algorithm
        else -> bits(key)?.let { "${key.algorithm} $it bits" } ?: key.algorithm
    }

    fun fromSpki(spki: ByteArray): PublicKey? = ALGORITHMS.firstNotNullOfOrNull { algorithm ->
        runCatching { KeyFactory.getInstance(algorithm).generatePublic(X509EncodedKeySpec(spki)) }.getOrNull()
    }
}

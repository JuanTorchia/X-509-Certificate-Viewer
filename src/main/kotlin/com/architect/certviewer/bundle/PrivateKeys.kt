package com.architect.certviewer.bundle

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.DSAPrivateKey
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.EdECPrivateKey
import java.security.interfaces.RSAPrivateCrtKey
import java.security.spec.DSAPublicKeySpec
import java.security.spec.ECFieldFp
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPublicKeySpec
import java.io.ByteArrayOutputStream

/** Derives the public key (SPKI DER) of an unencrypted PEM private key using only the JDK providers. */
internal object PrivateKeys {
    private val PKCS8_ALGORITHMS = listOf("RSA", "EC", "EdDSA", "DSA", "RSASSA-PSS")

    // AlgorithmIdentifier contents for PKCS#1 and SEC1 keys wrapped into PKCS#8.
    private val RSA_ENCRYPTION_OID = byteArrayOf(0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x01)
    private val DER_NULL = byteArrayOf(0x05, 0x00)
    private val EC_PUBLIC_KEY_OID = byteArrayOf(0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x02, 0x01)

    /** Returns null for key types this review does not handle (for example `DSA PRIVATE KEY` or `OPENSSH PRIVATE KEY`). */
    fun publicKeySpki(pemType: String, der: ByteArray): ByteArray? {
        val pkcs8 = when (pemType) {
            "PRIVATE KEY" -> der
            "RSA PRIVATE KEY" -> wrapPkcs8(RSA_ENCRYPTION_OID + DER_NULL, der)
            "EC PRIVATE KEY" -> wrapPkcs8(EC_PUBLIC_KEY_OID + (sec1CurveOid(der) ?: return null), der)
            else -> return null
        }
        val privateKey = PKCS8_ALGORITHMS.firstNotNullOfOrNull { algorithm ->
            runCatching { KeyFactory.getInstance(algorithm).generatePrivate(PKCS8EncodedKeySpec(pkcs8)) }.getOrNull()
        } ?: return null
        return publicKeyOf(privateKey)?.encoded
    }

    private fun publicKeyOf(key: PrivateKey): java.security.PublicKey? = when (key) {
        is RSAPrivateCrtKey -> KeyFactory.getInstance(key.algorithm).generatePublic(RSAPublicKeySpec(key.modulus, key.publicExponent))
        is ECPrivateKey -> KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(multiply(key.params, key.s), key.params))
        is DSAPrivateKey -> key.params.let { p ->
            KeyFactory.getInstance("DSA").generatePublic(DSAPublicKeySpec(p.g.modPow(key.x, p.p), p.p, p.q, p.g))
        }
        is EdECPrivateKey -> {
            // EdDSA derives the public key from the seed; the JDK only exposes that through key generation.
            val seed = key.bytes.orElse(null) ?: return null
            val generator = KeyPairGenerator.getInstance(key.params.name)
            generator.initialize(key.params, FixedSeed(seed))
            generator.generateKeyPair().public
        }
        else -> null
    }

    private class FixedSeed(private val seed: ByteArray) : SecureRandom() {
        override fun nextBytes(bytes: ByteArray) {
            seed.copyInto(bytes, endIndex = minOf(seed.size, bytes.size))
        }
    }

    // Affine double-and-add over a prime field: Q = s·G.
    private fun multiply(params: ECParameterSpec, scalar: BigInteger): ECPoint {
        val p = (params.curve.field as ECFieldFp).p
        val a = params.curve.a
        fun add(first: ECPoint, second: ECPoint): ECPoint {
            if (first == ECPoint.POINT_INFINITY) return second
            if (second == ECPoint.POINT_INFINITY) return first
            val slope = if (first.affineX == second.affineX) {
                if ((first.affineY + second.affineY).mod(p).signum() == 0) return ECPoint.POINT_INFINITY
                (first.affineX.pow(2) * BigInteger.valueOf(3) + a) * (first.affineY.shiftLeft(1)).modInverse(p)
            } else {
                (second.affineY - first.affineY) * (second.affineX - first.affineX).modInverse(p)
            }.mod(p)
            val x = (slope.pow(2) - first.affineX - second.affineX).mod(p)
            val y = (slope * (first.affineX - x) - first.affineY).mod(p)
            return ECPoint(x, y)
        }
        var result = ECPoint.POINT_INFINITY
        for (bit in scalar.bitLength() - 1 downTo 0) {
            result = add(result, result)
            if (scalar.testBit(bit)) result = add(result, params.generator)
        }
        return result
    }

    private fun wrapPkcs8(algorithmIdentifier: ByteArray, privateKey: ByteArray): ByteArray =
        tlv(0x30, byteArrayOf(0x02, 0x01, 0x00) + tlv(0x30, algorithmIdentifier) + tlv(0x04, privateKey))

    /** ECPrivateKey (RFC 5915): SEQUENCE { version, privateKey, [0] parameters OPTIONAL, [1] publicKey OPTIONAL }. */
    private fun sec1CurveOid(der: ByteArray): ByteArray? {
        val sequence = Der.read(der, 0)
        var offset = sequence.contentStart
        while (offset < sequence.end) {
            val element = Der.read(der, offset)
            if (element.tag == 0xA0) return der.copyOfRange(element.contentStart, element.end)
            offset = element.end
        }
        return null
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val length = content.size
        when {
            length < 0x80 -> out.write(length)
            length < 0x100 -> { out.write(0x81); out.write(length) }
            length < 0x10000 -> { out.write(0x82); out.write(length shr 8); out.write(length and 0xFF) }
            else -> { out.write(0x83); out.write(length shr 16); out.write((length shr 8) and 0xFF); out.write(length and 0xFF) }
        }
        out.write(content)
        return out.toByteArray()
    }

    private object Der {
        class Element(val tag: Int, val contentStart: Int, val end: Int)

        fun read(der: ByteArray, offset: Int): Element {
            val tag = der[offset].toInt() and 0xFF
            val first = der[offset + 1].toInt() and 0xFF
            var contentStart = offset + 2
            val length = if (first < 0x80) {
                first
            } else {
                val count = first and 0x7F
                require(count in 1..3) { "Unsupported DER length" }
                var value = 0
                repeat(count) { value = (value shl 8) or (der[contentStart++].toInt() and 0xFF) }
                value
            }
            require(contentStart + length <= der.size) { "Truncated DER" }
            return Element(tag, contentStart, contentStart + length)
        }
    }
}

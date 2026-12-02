package com.architect.certviewer.asn1

import java.math.BigInteger

class DerException(message: String) : IllegalArgumentException(message)

/** One DER TLV inside [data]. Only low tag numbers and definite lengths are supported, as DER requires. */
class DerElement internal constructor(
    private val data: ByteArray,
    val tag: Int,
    val start: Int,
    val contentStart: Int,
    val end: Int,
) {
    val tagClass: Int get() = tag and 0xC0
    val constructed: Boolean get() = tag and 0x20 != 0
    val tagNumber: Int get() = tag and 0x1F
    val length: Int get() = end - contentStart
    val content: ByteArray get() = data.copyOfRange(contentStart, end)
    val encoded: ByteArray get() = data.copyOfRange(start, end)

    fun children(): List<DerElement> = Der.readAll(data, contentStart, end)

    fun isContext(number: Int): Boolean = tagClass == Der.CONTEXT && tagNumber == number

    fun oid(): String = Der.decodeOid(content)

    fun integer(): BigInteger = BigInteger(content)
}

object Der {
    const val BOOLEAN = 0x01
    const val INTEGER = 0x02
    const val BIT_STRING = 0x03
    const val OCTET_STRING = 0x04
    const val NULL = 0x05
    const val OID = 0x06
    const val ENUMERATED = 0x0A
    const val UTF8_STRING = 0x0C
    const val PRINTABLE_STRING = 0x13
    const val T61_STRING = 0x14
    const val IA5_STRING = 0x16
    const val UTC_TIME = 0x17
    const val GENERALIZED_TIME = 0x18
    const val BMP_STRING = 0x1E
    const val SEQUENCE = 0x30
    const val SET = 0x31
    const val CONTEXT = 0x80

    /** Parses [data] as exactly one DER element. */
    fun parse(data: ByteArray): DerElement {
        val element = read(data, 0, data.size)
        if (element.end != data.size) throw DerException("Trailing bytes after DER element")
        return element
    }

    fun readAll(data: ByteArray, from: Int, to: Int): List<DerElement> {
        val elements = mutableListOf<DerElement>()
        var offset = from
        while (offset < to) {
            val element = read(data, offset, to)
            elements += element
            offset = element.end
        }
        return elements
    }

    private fun read(data: ByteArray, offset: Int, limit: Int): DerElement {
        if (offset + 2 > limit) throw DerException("Truncated DER header")
        val tag = data[offset].toInt() and 0xFF
        if (tag and 0x1F == 0x1F) throw DerException("High tag numbers are not supported")
        val first = data[offset + 1].toInt() and 0xFF
        var contentStart = offset + 2
        val length = when {
            first < 0x80 -> first.toLong()
            first == 0x80 -> throw DerException("Indefinite length is not DER")
            else -> {
                val count = first and 0x7F
                if (count > 4 || contentStart + count > limit) throw DerException("Unsupported DER length")
                var value = 0L
                repeat(count) { value = (value shl 8) or (data[contentStart + it].toLong() and 0xFF) }
                contentStart += count
                value
            }
        }
        if (contentStart + length > limit) throw DerException("DER length exceeds input")
        return DerElement(data, tag, offset, contentStart, contentStart + length.toInt())
    }

    fun decodeOid(content: ByteArray): String {
        if (content.isEmpty()) throw DerException("Empty OID")
        val arcs = mutableListOf<BigInteger>()
        var value = BigInteger.ZERO
        for (byte in content) {
            value = value.shiftLeft(7).or(BigInteger.valueOf((byte.toInt() and 0x7F).toLong()))
            if (byte.toInt() and 0x80 == 0) {
                arcs += value
                value = BigInteger.ZERO
            }
        }
        val first = arcs.first()
        val head = when {
            first < BigInteger.valueOf(40) -> listOf(BigInteger.ZERO, first)
            first < BigInteger.valueOf(80) -> listOf(BigInteger.ONE, first - BigInteger.valueOf(40))
            else -> listOf(BigInteger.TWO, first - BigInteger.valueOf(80))
        }
        return (head + arcs.drop(1)).joinToString(".")
    }

    // Encoding, for the TBS structures the certificate generator signs.

    fun tlv(tag: Int, content: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + encodeLength(content.size) + content

    fun sequence(vararg parts: ByteArray): ByteArray = tlv(SEQUENCE, concat(parts))

    fun integer(value: BigInteger): ByteArray = tlv(INTEGER, value.toByteArray())

    fun bitString(bytes: ByteArray, unusedBits: Int = 0): ByteArray = tlv(BIT_STRING, byteArrayOf(unusedBits.toByte()) + bytes)

    fun octetString(bytes: ByteArray): ByteArray = tlv(OCTET_STRING, bytes)

    fun explicit(number: Int, content: ByteArray): ByteArray = tlv(CONTEXT or 0x20 or number, content)

    fun oid(dotted: String): ByteArray {
        val arcs = dotted.split('.').map(::BigInteger)
        val body = java.io.ByteArrayOutputStream()
        base128(body, arcs[0].multiply(BigInteger.valueOf(40)).add(arcs[1]))
        arcs.drop(2).forEach { base128(body, it) }
        return tlv(OID, body.toByteArray())
    }

    private fun concat(parts: Array<out ByteArray>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        parts.forEach(out::write)
        return out.toByteArray()
    }

    private fun encodeLength(length: Int): ByteArray {
        if (length < 0x80) return byteArrayOf(length.toByte())
        val bytes = BigInteger.valueOf(length.toLong()).toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return byteArrayOf((0x80 or bytes.size).toByte()) + bytes
    }

    private fun base128(out: java.io.ByteArrayOutputStream, value: BigInteger) {
        val groups = ArrayDeque<Int>()
        var rest = value
        do {
            groups.addFirst(rest.toInt() and 0x7F)
            rest = rest.shiftRight(7)
        } while (rest.signum() > 0)
        groups.forEachIndexed { index, group -> out.write(if (index < groups.size - 1) group or 0x80 else group) }
    }
}

package com.architect.certviewer.model

import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant

data class PublicTlsLifetime(
    val publicWebPki: Boolean,
    val validityDays: Long,
    val maximumDays: Int,
    val compliant: Boolean,
    val renewBefore: Instant,
    val nextReduction: Reduction?,
) {
    data class Reduction(val effective: Instant, val maximumDays: Int)
}

/** CA/Browser Forum SC-081 lifetime schedule for publicly trusted TLS subscriber certificates. */
object PublicTlsLifetimes {
    private val MARCH_2026 = Instant.parse("2026-03-15T00:00:00Z")
    private val MARCH_2027 = Instant.parse("2027-03-15T00:00:00Z")
    private val MARCH_2029 = Instant.parse("2029-03-15T00:00:00Z")
    private const val SCT_LIST_OID = "1.3.6.1.4.1.11129.2.4.2"
    private const val SERVER_AUTH_OID = "1.3.6.1.5.5.7.3.1"
    private const val ANY_EKU_OID = "2.5.29.37.0"

    fun analyze(cert: X509Certificate): PublicTlsLifetime {
        val issued = cert.notBefore.toInstant()
        val expires = cert.notAfter.toInstant()
        val seconds = Duration.between(issued, expires).seconds.coerceAtLeast(0)
        // Baseline Requirements 6.3.2 count any fraction beyond a 86,400-second day as another day.
        val days = (validitySeconds(cert) + 86_399) / 86_400
        val maximum = maximumDays(issued)
        return PublicTlsLifetime(
            publicWebPki = isPublicTlsSubscriber(cert),
            validityDays = days,
            maximumDays = maximum,
            compliant = days <= maximum,
            renewBefore = issued.plusSeconds(seconds * 2 / 3),
            nextReduction = firstAutomationReduction(issued, days),
        )
    }

    fun maximumDays(issued: Instant): Int = when {
        issued < MARCH_2026 -> 398
        issued < MARCH_2027 -> 200
        issued < MARCH_2029 -> 100
        else -> 47
    }

    private fun firstAutomationReduction(issued: Instant, validityDays: Long): PublicTlsLifetime.Reduction? = listOf(
        PublicTlsLifetime.Reduction(MARCH_2026, 200),
        PublicTlsLifetime.Reduction(MARCH_2027, 100),
        PublicTlsLifetime.Reduction(MARCH_2029, 47),
    ).firstOrNull { it.effective > issued && validityDays > it.maximumDays }

    /**
     * Baseline Requirements "Short-lived Subscriber Certificate" (section 1.6.1): validity period of at most 10 days when
     * issued before 2026-03-15 and at most 7 days from then on. Such certificates are exempt from OCSP and CRL pointers.
     */
    fun isShortLivedSubscriber(cert: X509Certificate): Boolean {
        if (cert.basicConstraints >= 0) return false
        val issued = cert.notBefore.toInstant()
        return validitySeconds(cert) <= (if (issued < MARCH_2026) 10 else 7) * 86_400L
    }

    /** Baseline Requirements 1.6.1 and RFC 5280 define the validity period from notBefore through notAfter, inclusive. */
    private fun validitySeconds(cert: X509Certificate): Long =
        (Duration.between(cert.notBefore.toInstant(), cert.notAfter.toInstant()).seconds + 1).coerceAtLeast(0)

    /** Conservative WebPKI detection: CT-logged, non-CA TLS certificate. Private PKI is not classified as public. */
    fun isPublicTlsSubscriber(cert: X509Certificate): Boolean {
        if (cert.basicConstraints >= 0 || cert.getExtensionValue(SCT_LIST_OID) == null) return false
        val eku = runCatching { cert.extendedKeyUsage.orEmpty() }.getOrDefault(emptyList())
        val tlsPurpose = eku.isEmpty() || SERVER_AUTH_OID in eku || ANY_EKU_OID in eku
        val hasDnsName = runCatching { cert.subjectAlternativeNames.orEmpty().any { it.getOrNull(0) == 2 } }.getOrDefault(false)
        return tlsPurpose && hasDnsName
    }
}

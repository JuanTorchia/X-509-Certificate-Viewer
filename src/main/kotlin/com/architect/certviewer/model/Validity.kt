package com.architect.certviewer.model

import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import javax.naming.ldap.LdapName

enum class ValidityLevel { EXPIRED, NOT_YET_VALID, EXPIRING, VALID }

data class ValiditySummary(val level: ValidityLevel, val message: String)

/** The one-line verdict shown at the top of every certificate file. */
object Validity {
    const val DEFAULT_EXPIRING_DAYS = 30
    const val MIN_EXPIRING_DAYS = 1
    const val MAX_EXPIRING_DAYS = 3650

    private val DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC)

    fun summarize(certificates: List<X509Certificate>, now: Instant = Instant.now(), expiringDays: Int = DEFAULT_EXPIRING_DAYS): ValiditySummary? {
        if (certificates.isEmpty()) return null
        val normalizedExpiringDays = normalizeExpiringDays(expiringDays)
        val total = certificates.size
        fun ofTotal(count: Int) = if (total == 1) "" else "$count of $total certificates: "

        val expired = certificates.filter { it.notAfter.toInstant() < now }.sortedBy { it.notAfter }
        if (expired.isNotEmpty()) {
            val first = expired.first()
            val detail = "\"${label(first)}\" expired on ${date(first.notAfter.toInstant())} (${days(first.notAfter.toInstant(), now)} days ago)"
            return ValiditySummary(ValidityLevel.EXPIRED, if (total == 1) "Expired: $detail." else "${ofTotal(expired.size)}expired. $detail.")
        }

        val notYetValid = certificates.filter { it.notBefore.toInstant() > now }.sortedBy { it.notBefore }
        if (notYetValid.isNotEmpty()) {
            val first = notYetValid.first()
            val detail = "\"${label(first)}\" is not valid until ${date(first.notBefore.toInstant())}"
            return ValiditySummary(ValidityLevel.NOT_YET_VALID, if (total == 1) "Not yet valid: $detail." else "${ofTotal(notYetValid.size)}not yet valid. $detail.")
        }

        val earliest = certificates.minBy { it.notAfter }
        val expiry = earliest.notAfter.toInstant()
        val left = days(now, expiry)
        val detail = "\"${label(earliest)}\" expires on ${date(expiry)} (in $left ${if (left == 1L) "day" else "days"})"
        val expiring = certificates.count { days(now, it.notAfter.toInstant()) <= expiringThreshold(it, normalizedExpiringDays) }
        if (expiring > 0) {
            return ValiditySummary(
                ValidityLevel.EXPIRING,
                if (total == 1) "Expires soon: $detail." else "${ofTotal(expiring)}expiring within $normalizedExpiringDays days. $detail.",
            )
        }
        return ValiditySummary(ValidityLevel.VALID, if (total == 1) "Valid. $detail." else "All $total certificates are valid. Earliest expiry: $detail.")
    }

    /**
     * The configured threshold, capped at a third of the certificate lifetime so short-lived certificates (for example
     * 6-day ACME certificates) are not reported as expiring from the moment they are issued.
     */
    fun expiringThreshold(cert: X509Certificate, expiringDays: Int): Double =
        minOf(normalizeExpiringDays(expiringDays).toDouble(), Duration.between(cert.notBefore.toInstant(), cert.notAfter.toInstant()).seconds / 86_400.0 / 3)

    /** Keeps persisted or programmatic threshold values inside the range exposed by Settings. */
    fun normalizeExpiringDays(expiringDays: Int): Int = expiringDays.coerceIn(MIN_EXPIRING_DAYS, MAX_EXPIRING_DAYS)

    fun date(instant: Instant): String = DATE.format(instant)

    private fun days(from: Instant, to: Instant): Long = Duration.between(from, to).toDays()

    fun label(cert: X509Certificate): String = runCatching {
        LdapName(cert.subjectX500Principal.name).rdns.lastOrNull { it.type.equals("CN", ignoreCase = true) }?.value?.toString()
    }.getOrNull() ?: cert.subjectX500Principal.name.ifEmpty { cert.serialNumber.toString(16).uppercase() }
}

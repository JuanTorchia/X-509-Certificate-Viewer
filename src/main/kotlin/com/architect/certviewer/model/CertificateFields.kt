package com.architect.certviewer.model

import com.architect.certviewer.X509ParserService
import com.architect.certviewer.asn1.Oids
import com.intellij.openapi.components.service
import java.security.cert.X509Certificate

/** The labelled fields the viewer card and the comparison show, in display order. Optional extensions are omitted when absent. */
object CertificateFields {
    fun of(cert: X509Certificate): List<Pair<String, String>> {
        val parser = service<X509ParserService>()
        val rows = mutableListOf<Pair<String, String>>()
        rows += "Subject" to cert.subjectX500Principal.readableName
        rows += "Issuer" to cert.issuerX500Principal.readableName
        rows += "Serial" to cert.serialNumber.toString(16).uppercase()
        rows += "Not Before" to Validity.date(cert.notBefore.toInstant())
        rows += "Not After" to Validity.date(cert.notAfter.toInstant())
        if (cert.basicConstraints < 0) {
            val lifetime = PublicTlsLifetimes.analyze(cert)
            rows += "Renew Before" to Validity.date(lifetime.renewBefore)
            rows += "SC-081 Lifetime" to if (lifetime.publicWebPki) {
                buildString {
                    append("${lifetime.validityDays} days / ${lifetime.maximumDays} days maximum")
                    append(if (lifetime.compliant) " (compliant)" else " (exceeds limit)")
                    append("; schedule: 398 days before 2026-03-15, 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15")
                    lifetime.nextReduction?.let { append("; automation needed before ${Validity.date(it.effective)} (${it.maximumDays}-day maximum)") }
                }
            } else {
                "Private or non-WebPKI certificate detected; public TLS limits are not applied"
            }
        }
        rows += "Public Key" to PublicKeys.describe(cert.publicKey)
        rows += "Signature" to (Oids.signatureAlgorithm(cert.sigAlgOID) ?: cert.sigAlgName)
        rows += "SHA-256" to parser.getFingerprint(cert, "SHA-256")
        rows += "SHA-1" to parser.getFingerprint(cert, "SHA-1")

        // Common X.509 extensions. Read-only metadata: no trust, path, or revocation validation is implied.
        parser.getSubjectAlternativeNames(cert).takeIf { it.isNotEmpty() }?.let { rows += SUBJECT_ALT_NAMES to it.joinToString(", ") }
        parser.getKeyUsageLabels(cert).takeIf { it.isNotEmpty() }?.let { rows += "Key Usage" to it.joinToString(", ") }
        parser.getExtendedKeyUsageLabels(cert).takeIf { it.isNotEmpty() }?.let { rows += "Extended Key Usage" to it.joinToString(", ") }
        rows += "Basic Constraints" to parser.getBasicConstraintsLabel(cert)
        parser.getSubjectKeyIdentifierHex(cert)?.let { rows += "Subject Key ID" to it }
        return rows
    }

    const val SUBJECT_ALT_NAMES = "Subject Alt Names"
}

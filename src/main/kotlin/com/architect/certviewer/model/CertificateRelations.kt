package com.architect.certviewer.model

import java.security.NoSuchAlgorithmException
import java.security.cert.X509Certificate

/** The issuer name matches and the issuer's public key verifies the signature. */
internal fun X509Certificate.isIssuedBy(issuer: X509Certificate): Boolean =
    issuerX500Principal == issuer.subjectX500Principal && runCatching { verify(issuer.publicKey) }.isSuccess

/** Like [isIssuedBy], but the matching name decides when the JDK cannot verify the algorithm (ML-DSA before JDK 24). */
private fun X509Certificate.isRelatedTo(issuer: X509Certificate): Boolean = try {
    verify(issuer.publicKey)
    true
} catch (e: NoSuchAlgorithmException) {
    true
} catch (e: Exception) {
    false
}

enum class CertificateRole(val title: String) {
    /** Signed by another certificate of the file, or the only one in it. */
    MAIN("Main Certificate"),

    /** Signs another certificate of the file. */
    ISSUER("Issuer Certificate"),

    /** Not related to any other certificate of the file, such as each root of a CA bundle. */
    INDEPENDENT("Certificate"),
}

/** [issuedByNext] is true when the certificate that follows in the file signed this one. */
data class CertificateRelation(val role: CertificateRole, val issuedByNext: Boolean)

object CertificateRelations {
    fun of(certificates: List<X509Certificate>): List<CertificateRelation> {
        if (certificates.size == 1) return listOf(CertificateRelation(CertificateRole.MAIN, issuedByNext = false))
        val bySubject = certificates.indices.groupBy { certificates[it].subjectX500Principal }
        // A self-signed certificate is its own issuer: a second copy of the same root does not make a chain.
        val issuersOf = certificates.map { cert ->
            val candidates = bySubject[cert.issuerX500Principal].orEmpty()
            val selfSigned = cert.issuerX500Principal == cert.subjectX500Principal && cert.isRelatedTo(cert)
            if (selfSigned) emptyList() else candidates.filter { cert.isRelatedTo(certificates[it]) }
        }
        val issuers = issuersOf.flatten().toSet()
        return certificates.indices.map { index ->
            val role = when {
                index in issuers -> CertificateRole.ISSUER
                issuersOf[index].isNotEmpty() -> CertificateRole.MAIN
                else -> CertificateRole.INDEPENDENT
            }
            CertificateRelation(role, issuedByNext = index + 1 in issuersOf[index])
        }
    }
}

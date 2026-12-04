package com.architect.certviewer.remote

import com.intellij.openapi.util.Key

enum class ReportStatus { OK, PROBLEM, INFO }

data class ReportLine(val status: ReportStatus, val text: String)

/** The connection summary shown above a fetched chain in the viewer. */
object FetchedChainReport {
    /** Set on the in-memory PEM file that holds a fetched chain. */
    val KEY: Key<FetchedChain> = Key.create("com.architect.certviewer.fetchedChain")

    private const val MAX_LISTED_NAMES = 10

    fun lines(chain: FetchedChain): List<ReportLine> = buildList {
        val connection = buildString {
            append(chain.serverName?.let { "Server name (SNI): $it" } ?: "No server name (SNI) sent: the target is an IP address")
            append(". ${chain.protocol}, ${chain.cipherSuite}")
            chain.proxy?.let { append(", through the $it") }
            append('.')
        }
        add(ReportLine(ReportStatus.INFO, connection))

        add(
            if (chain.trust.trusted) {
                ReportLine(ReportStatus.OK, "Trusted: the chain validates against the ${chain.trust.trustedBy}.")
            } else {
                ReportLine(ReportStatus.PROBLEM, "Not trusted by the IDE or JDK trust store: ${chain.trust.failure}.")
            },
        )

        val hostname = chain.hostname
        add(
            when {
                hostname.matches -> ReportLine(ReportStatus.OK, "Hostname ${hostname.name} matches ${hostname.matchedEntry}.")
                hostname.entries.isEmpty() -> ReportLine(
                    ReportStatus.PROBLEM,
                    "Hostname ${hostname.name} does not match: the certificate has no DNS or IP Subject Alternative Names, and clients ignore the subject CN.",
                )
                else -> {
                    val listed = hostname.entries.take(MAX_LISTED_NAMES).joinToString(", ")
                    val more = if (hostname.entries.size > MAX_LISTED_NAMES) " and ${hostname.entries.size - MAX_LISTED_NAMES} more" else ""
                    ReportLine(ReportStatus.PROBLEM, "Hostname ${hostname.name} does not match the certificate's names: $listed$more.")
                }
            },
        )

        val count = chain.certificates.size
        add(ReportLine(ReportStatus.INFO, "The server sent $count ${if (count == 1) "certificate" else "certificates"}, shown below in the order received."))
    }
}

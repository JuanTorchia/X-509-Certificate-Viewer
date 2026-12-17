package com.architect.certviewer.remote

import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/** A trust store the fetched chain is checked against, such as the JDK `cacerts` or the IDE's accepted certificates. */
class TrustSource(val label: String, val check: (Array<X509Certificate>, String) -> Unit) {
    constructor(label: String, trustManager: X509TrustManager) : this(label, trustManager::checkServerTrusted)
}

/** [trustedBy] is the label of the first trust source that accepted the chain; [failure] says why none did. */
data class TrustVerdict(val trustedBy: String?, val failure: String?) {
    val trusted: Boolean get() = trustedBy != null
}

data class FetchedChain(
    val target: HostTarget,
    /** The SNI sent, or null when the target is an IP address and no server name was given. */
    val serverName: String?,
    /** In the order the server sent them. */
    val certificates: List<X509Certificate>,
    val protocol: String,
    val cipherSuite: String,
    val trust: TrustVerdict,
    val hostname: HostnameVerdict,
    val proxy: String?,
)

class FetchException(message: String) : IOException(message)

/**
 * Connects to a TLS server only to read the certificate chain it presents. The client's trust manager records the
 * chain and then rejects it, so the handshake always stops right there: expired, self-signed or mismatched chains can
 * still be inspected, no connection is ever completed with an unverified peer, and no application data is sent.
 * Trust and hostname are evaluated separately and reported, never enforced.
 */
object TlsChainFetcher {
    const val DEFAULT_TIMEOUT_MS = 10_000

    fun fetch(
        target: HostTarget,
        serverName: String?,
        trustSources: List<TrustSource>,
        proxy: Proxy = Proxy.NO_PROXY,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
    ): FetchedChain {
        val sni = serverName?.trim()?.removeSuffix(".")?.ifEmpty { null } ?: target.host.takeUnless(HostTarget::isIpLiteral)
        val asciiSni = sni?.let(HostTarget::toAscii)
        val asciiHost = target.asciiHost
        val capture = CapturingTrustManager()
        val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(capture), null) }

        val raw = Socket(proxy)
        try {
            raw.soTimeout = timeoutMs
            val address = if (proxy.type() == Proxy.Type.DIRECT) InetSocketAddress(asciiHost, target.port) else InetSocketAddress.createUnresolved(asciiHost, target.port)
            if (address.isUnresolved && proxy.type() == Proxy.Type.DIRECT) throw UnknownHostException(target.host)
            raw.connect(address, timeoutMs)
            (context.socketFactory.createSocket(raw, asciiSni ?: asciiHost, target.port, true) as SSLSocket).use { socket ->
                socket.sslParameters = socket.sslParameters.apply {
                    serverNames = if (asciiSni != null && !HostTarget.isIpLiteral(asciiSni)) listOf(SNIHostName(asciiSni)) else emptyList()
                }
                try {
                    socket.startHandshake()
                } catch (e: SSLHandshakeException) {
                    if (capture.captured == null) throw e
                }
            }
        } catch (e: IOException) {
            throw FetchException(describe(e, target, proxy, timeoutMs))
        } finally {
            raw.close()
        }

        val captured = capture.captured ?: throw FetchException("${target.display} finished the TLS handshake without sending a certificate.")
        val certificates = captured.chain
        if (certificates.isEmpty()) throw FetchException("${target.display} sent an empty certificate chain.")
        return FetchedChain(
            target = target,
            serverName = sni,
            certificates = certificates,
            protocol = captured.protocol,
            cipherSuite = captured.cipherSuite,
            trust = evaluateTrust(certificates, captured.authType, trustSources),
            hostname = HostnameMatch.check(certificates.first(), sni ?: target.host),
            proxy = proxy.takeIf { it.type() != Proxy.Type.DIRECT }?.let { "${it.type().name} proxy ${it.address()}" },
        )
    }

    fun evaluateTrust(chain: List<X509Certificate>, authType: String, sources: List<TrustSource>): TrustVerdict {
        var failure: String? = null
        for (source in sources) {
            try {
                source.check(chain.toTypedArray(), authType)
                return TrustVerdict(source.label, null)
            } catch (e: CertificateException) {
                failure = failure ?: rootCause(e)
            }
        }
        return TrustVerdict(null, failure ?: "no trust store available")
    }

    private fun describe(e: IOException, target: HostTarget, proxy: Proxy, timeoutMs: Int): String {
        val via = if (proxy.type() == Proxy.Type.DIRECT) "" else " through the ${proxy.type().name} proxy ${proxy.address()}"
        return when (e) {
            is UnknownHostException -> "Unknown host ${target.host}: the name does not resolve$via."
            is SocketTimeoutException -> "No answer from ${target.display}$via within ${timeoutMs / 1000.0} seconds."
            is ConnectException -> "Could not connect to ${target.display}$via: ${e.message ?: "connection refused"}."
            is NoRouteToHostException -> "No route to ${target.display}$via."
            is SSLHandshakeException -> "TLS handshake with ${target.display} failed: ${rootCause(e)}. " +
                "Check the port, and the server name (SNI) if the server hosts several sites."
            is SSLException -> "${target.display} did not answer with TLS: ${rootCause(e)}. Is this a TLS port?"
            else -> "Connection to ${target.display}$via failed: ${rootCause(e)}."
        }
    }

    private fun rootCause(e: Throwable): String {
        var cause = e
        while (cause.cause != null && cause.cause !== cause) cause = cause.cause!!
        return cause.message ?: cause.javaClass.simpleName
    }

    private class Captured(val chain: List<X509Certificate>, val authType: String, val protocol: String, val cipherSuite: String)

    /**
     * Records the server chain with the negotiated protocol and cipher suite, then rejects it to end the handshake.
     * Extending [X509ExtendedTrustManager] keeps the JDK from adding its own hostname and algorithm checks first.
     */
    private class CapturingTrustManager : X509ExtendedTrustManager() {
        @Volatile
        var captured: Captured? = null

        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String, socket: Socket?) {
            val session = (socket as? SSLSocket)?.handshakeSession
            captured = Captured(chain.toList(), authType, session?.protocol ?: "TLS", session?.cipherSuite ?: "unknown cipher suite")
            throw CertificateException("Chain captured for inspection; the connection is not used")
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) = checkServerTrusted(chain, authType, null as Socket?)

        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String, engine: SSLEngine?) = checkServerTrusted(chain, authType, null as Socket?)

        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) = throw CertificateException("Client authentication is not supported")

        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String, socket: Socket?) = checkClientTrusted(chain, authType)

        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String, engine: SSLEngine?) = checkClientTrusted(chain, authType)

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}

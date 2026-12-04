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
 * Connects to a TLS server only to read the certificate chain it presents. The handshake accepts any chain so that
 * expired, self-signed or mismatched certificates can still be inspected; trust and hostname are evaluated afterwards
 * and reported, never enforced. No application data is sent.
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
        val capture = CapturingTrustManager()
        val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(capture), null) }

        val raw = Socket(proxy)
        try {
            raw.soTimeout = timeoutMs
            val address = if (proxy.type() == Proxy.Type.DIRECT) InetSocketAddress(target.host, target.port) else InetSocketAddress.createUnresolved(target.host, target.port)
            if (address.isUnresolved && proxy.type() == Proxy.Type.DIRECT) throw UnknownHostException(target.host)
            raw.connect(address, timeoutMs)
            (context.socketFactory.createSocket(raw, sni ?: target.host, target.port, true) as SSLSocket).use { socket ->
                socket.sslParameters = socket.sslParameters.apply {
                    serverNames = if (sni != null && !HostTarget.isIpLiteral(sni)) listOf(SNIHostName(sni)) else emptyList()
                }
                socket.startHandshake()
                val session = socket.session
                val certificates = session.peerCertificates.filterIsInstance<X509Certificate>()
                if (certificates.isEmpty()) throw FetchException("${target.display} completed the TLS handshake without sending a certificate.")
                return FetchedChain(
                    target = target,
                    serverName = sni,
                    certificates = certificates,
                    protocol = session.protocol,
                    cipherSuite = session.cipherSuite,
                    trust = evaluateTrust(certificates, capture.authType ?: "UNKNOWN", trustSources),
                    hostname = HostnameMatch.check(certificates.first(), sni ?: target.host),
                    proxy = proxy.takeIf { it.type() != Proxy.Type.DIRECT }?.let { "${it.type().name} proxy ${it.address()}" },
                )
            }
        } catch (e: FetchException) {
            throw e
        } catch (e: IOException) {
            throw FetchException(describe(e, target, proxy, timeoutMs))
        } finally {
            raw.close()
        }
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

    /**
     * Accepts every chain and remembers the key exchange type for the later trust check. Extending
     * [X509ExtendedTrustManager] keeps the JDK from wrapping it with its own hostname and algorithm checks.
     */
    private class CapturingTrustManager : X509ExtendedTrustManager() {
        @Volatile
        var authType: String? = null

        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
            this.authType = authType
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String, socket: Socket?) = checkServerTrusted(chain, authType)

        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String, engine: SSLEngine?) = checkServerTrusted(chain, authType)

        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) = throw CertificateException("Client authentication is not supported")

        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String, socket: Socket?) = checkClientTrusted(chain, authType)

        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String, engine: SSLEngine?) = checkClientTrusted(chain, authType)

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}

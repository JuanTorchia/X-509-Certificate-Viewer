package com.architect.certviewer.remote

import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.Principal
import java.security.PrivateKey
import java.security.KeyPair
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.ssl.SNIHostName
import javax.net.ssl.SNIMatcher
import javax.net.ssl.SNIServerName
import javax.net.ssl.StandardConstants
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

/** A TLS server on 127.0.0.1 that presents [chain] and records the SNI each client sent. */
class TlsServerFixture(key: KeyPair, chain: List<X509Certificate>) : AutoCloseable {
    private val server: SSLServerSocket
    val requestedServerNames: MutableList<String> = CopyOnWriteArrayList()
    val port: Int get() = server.localPort

    init {
        // A key manager rather than a key store, so the fixture can also send a chain out of order.
        val keyManager = object : X509ExtendedKeyManager() {
            override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?) = ALIAS
            override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?) = ALIAS
            override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?) = arrayOf(ALIAS)
            override fun getCertificateChain(alias: String?) = chain.toTypedArray()
            override fun getPrivateKey(alias: String?): PrivateKey = key.private
            override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?) = null
            override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?) = null
        }
        val context = SSLContext.getInstance("TLS").apply { init(arrayOf(keyManager), null, null) }
        server = context.serverSocketFactory.createServerSocket(0, 10, InetAddress.getLoopbackAddress()) as SSLServerSocket
        // The client aborts every handshake once it has the chain, so record the SNI while reading the ClientHello.
        server.sslParameters = server.sslParameters.apply {
            sniMatchers = listOf(object : SNIMatcher(StandardConstants.SNI_HOST_NAME) {
                override fun matches(serverName: SNIServerName): Boolean {
                    requestedServerNames += (serverName as? SNIHostName)?.asciiName ?: SNIHostName(serverName.encoded).asciiName
                    return true
                }
            })
        }
        thread(isDaemon = true, name = "tls-fixture") {
            while (!server.isClosed) {
                val socket = runCatching { server.accept() as SSLSocket }.getOrNull() ?: break
                runCatching {
                    socket.use {
                        it.soTimeout = 5_000
                        it.startHandshake()
                    }
                }
            }
        }
    }

    override fun close() = server.close()

    companion object {
        private const val ALIAS = "server"

        /** A trust manager that trusts only [root]. */
        fun trusting(root: X509Certificate): X509TrustManager {
            val store = KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                setCertificateEntry("root", root)
            }
            return TrustManagerFactory.getInstance("PKIX").apply { init(store) }.trustManagers.filterIsInstance<X509TrustManager>().first()
        }

        /** Accepts TCP connections and never answers, to exercise the read timeout. */
        fun silentServer(): ServerSocket {
            val server = ServerSocket(0, 10, InetAddress.getLoopbackAddress())
            val held = CopyOnWriteArrayList<Socket>()
            thread(isDaemon = true, name = "silent-fixture") {
                while (!server.isClosed) held += runCatching { server.accept() }.getOrNull() ?: break
            }
            return server
        }

        /** Answers every connection with plain HTTP, as a non-TLS port would. */
        fun plainHttpServer(): ServerSocket {
            val server = ServerSocket(0, 10, InetAddress.getLoopbackAddress())
            thread(isDaemon = true, name = "plain-fixture") {
                while (!server.isClosed) {
                    val socket = runCatching { server.accept() }.getOrNull() ?: break
                    runCatching {
                        socket.use {
                            it.getOutputStream().write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                            it.getOutputStream().flush()
                            it.getInputStream().readNBytes(1024)
                        }
                    }
                }
            }
            return server
        }
    }
}

package com.architect.certviewer.remote

const val REMOTE_HOSTS_FILE = "certview-hosts.yaml"

data class RemoteHostEntry(
    val target: HostTarget,
    val sni: String?,
    val label: String?,
    val line: Int,
)

data class RemoteHostsProblem(val line: Int, val message: String)

data class RemoteHostsManifest(val entries: List<RemoteHostEntry>, val problems: List<RemoteHostsProblem>)

/** Small, deliberately strict parser for the documented hosts manifest. Comments and quoted scalar values are supported. */
object RemoteHostsManifestParser {
    private val keys = setOf("host", "port", "sni", "label")

    fun parse(text: String): RemoteHostsManifest {
        val entries = mutableListOf<RemoteHostEntry>()
        val problems = mutableListOf<RemoteHostsProblem>()
        var current: MutableMap<String, String>? = null
        var currentLine = 0
        var sawHosts = false

        fun finish() {
            val values = current ?: return
            val host = values["host"]
            if (host.isNullOrBlank()) {
                problems += RemoteHostsProblem(currentLine, "Each entry needs a host")
            } else {
                val targetText = if (values["port"].isNullOrBlank()) host else if (':' in host && !host.startsWith("[")) "[$host]:${values["port"]}" else "$host:${values["port"]}"
                runCatching { HostTarget.parse(targetText) }
                    .onSuccess { target ->
                        val sni = values["sni"]?.trim()?.ifEmpty { null }
                        if (sni != null && (HostTarget.isIpLiteral(sni) || runCatching { HostTarget.parse(sni) }.getOrNull()?.host != sni.removeSuffix("."))) {
                            problems += RemoteHostsProblem(currentLine, "sni must be a DNS name without a port")
                        } else {
                            entries += RemoteHostEntry(target, sni, values["label"]?.trim()?.ifEmpty { null }, currentLine)
                        }
                    }
                    .onFailure { problems += RemoteHostsProblem(currentLine, it.message ?: "Invalid host entry") }
            }
            current = null
        }

        text.lines().forEachIndexed { index, raw ->
            val line = index + 1
            val clean = stripComment(raw).trim()
            if (clean.isEmpty() || clean == "---") return@forEachIndexed
            if (clean == "hosts:") {
                if (sawHosts) problems += RemoteHostsProblem(line, "hosts may only be declared once")
                sawHosts = true
                return@forEachIndexed
            }
            if (clean.startsWith("-")) {
                finish()
                current = linkedMapOf()
                currentLine = line
                val value = clean.removePrefix("-").trim()
                if (value.isNotEmpty()) {
                    val key = value.substringBefore(':').trim()
                    if (key in keys && ':' in value) put(current!!, key, value.substringAfter(':'), line, problems)
                    else current!!["host"] = unquote(value)
                }
                return@forEachIndexed
            }
            if (current != null && ':' in clean) {
                val key = clean.substringBefore(':').trim()
                if (key !in keys) problems += RemoteHostsProblem(line, "Unknown field '$key'")
                else put(current!!, key, clean.substringAfter(':'), line, problems)
            } else {
                problems += RemoteHostsProblem(line, if (!sawHosts) "Expected a top-level hosts: list" else "Expected a list entry beginning with -")
            }
        }
        finish()
        if (!sawHosts && entries.isEmpty() && problems.isEmpty()) problems += RemoteHostsProblem(1, "Expected a top-level hosts: list")
        return RemoteHostsManifest(entries, problems)
    }

    private fun put(values: MutableMap<String, String>, key: String, raw: String, line: Int, problems: MutableList<RemoteHostsProblem>) {
        if (key in values) problems += RemoteHostsProblem(line, "Duplicate field '$key'")
        values[key] = unquote(raw.trim())
    }

    private fun stripComment(value: String): String {
        var quote: Char? = null
        value.forEachIndexed { index, char ->
            if (char == '\'' || char == '"') quote = if (quote == char) null else if (quote == null) char else quote
            if (char == '#' && quote == null && (index == 0 || value[index - 1].isWhitespace())) return value.substring(0, index)
        }
        return value
    }

    private fun unquote(value: String): String = value.trim().let {
        if (it.length >= 2 && ((it.first() == '"' && it.last() == '"') || (it.first() == '\'' && it.last() == '\''))) it.substring(1, it.length - 1) else it
    }
}

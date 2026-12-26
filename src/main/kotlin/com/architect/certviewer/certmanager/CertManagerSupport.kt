package com.architect.certviewer.certmanager

import com.intellij.codeInspection.InspectionManager
import com.intellij.codeInspection.LocalInspectionTool
import com.intellij.codeInspection.LocalQuickFix
import com.intellij.codeInspection.ProblemDescriptor
import com.intellij.codeInspection.ProblemHighlightType
import com.intellij.lang.documentation.AbstractDocumentationProvider
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.DumbService
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.text.StringUtil
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiFile
import com.intellij.psi.PsiManager
import com.intellij.psi.search.FilenameIndex
import com.intellij.psi.search.GlobalSearchScope
import com.jetbrains.jsonSchema.extension.JsonSchemaFileProvider
import com.jetbrains.jsonSchema.extension.JsonSchemaProviderFactory
import com.jetbrains.jsonSchema.extension.SchemaType
import org.jetbrains.yaml.psi.YAMLDocument
import org.jetbrains.yaml.psi.YAMLFile
import org.jetbrains.yaml.psi.YAMLKeyValue
import org.jetbrains.yaml.psi.YAMLMapping
import org.jetbrains.yaml.psi.YAMLScalar
import org.jetbrains.yaml.psi.YAMLSequence
import org.jetbrains.yaml.psi.YAMLValue

private const val CERT_MANAGER_API_VERSION = "cert-manager.io/v1"
private val CERT_MANAGER_KINDS = setOf("Certificate", "CertificateRequest", "Issuer", "ClusterIssuer")

data class CertManagerResource(
    val mapping: YAMLMapping,
    val apiVersion: String,
    val kind: String,
    val metadata: YAMLMapping?,
    val spec: YAMLMapping?,
) {
    val name: String get() = metadata?.string("name") ?: "unnamed"
    val namespace: String get() = metadata?.string("namespace") ?: "default"
    val dynamic: Boolean get() = mapping.text.contains("{{")
}

data class CertManagerFinding(
    val code: String,
    val message: String,
    val severity: Severity,
    val element: PsiElement,
) {
    enum class Severity { WARNING, INFO }
}

object CertManagerYaml {
    fun resources(file: YAMLFile): List<CertManagerResource> =
        file.documents.mapNotNull(::resource)

    fun allResources(file: YAMLFile): List<CertManagerResource> =
        file.documents.mapNotNull { document ->
            val mapping = document.topLevelValue as? YAMLMapping ?: return@mapNotNull null
            val apiVersion = mapping.string("apiVersion") ?: return@mapNotNull null
            val kind = mapping.string("kind") ?: return@mapNotNull null
            CertManagerResource(mapping, apiVersion, kind, mapping.mapping("metadata"), mapping.mapping("spec"))
        }

    fun resource(document: YAMLDocument): CertManagerResource? {
        val mapping = document.topLevelValue as? YAMLMapping ?: return null
        val apiVersion = mapping.string("apiVersion") ?: return null
        val kind = mapping.string("kind") ?: return null
        if (apiVersion != CERT_MANAGER_API_VERSION || kind !in CERT_MANAGER_KINDS) return null
        return CertManagerResource(mapping, apiVersion, kind, mapping.mapping("metadata"), mapping.mapping("spec"))
    }

    fun resourceAt(element: PsiElement?): CertManagerResource? {
        var current = element
        while (current != null && current !is YAMLDocument) current = current.parent
        return current?.let(::resource)
    }
}

object CertManagerValidator {
    fun validate(resources: List<CertManagerResource>, workspace: List<CertManagerResource>, complete: Boolean = true): List<CertManagerFinding> =
        resources.flatMap { resource ->
            when (resource.kind) {
                "Certificate" -> certificate(resource, workspace, complete)
                "Issuer", "ClusterIssuer" -> issuer(resource, workspace, complete)
                else -> emptyList()
            }
        }

    private fun certificate(resource: CertManagerResource, workspace: List<CertManagerResource>, complete: Boolean): List<CertManagerFinding> {
        val spec = resource.spec ?: return emptyList()
        val findings = mutableListOf<CertManagerFinding>()
        val dnsNames = spec.strings("dnsNames")
        val commonName = spec.string("commonName")
        if (spec.boolean("isCA") != true && dnsNames.isEmpty() && commonName == null && !resource.dynamic) {
            findings += finding(resource, "dnsNames", "empty-names", "Certificate has no dnsNames or commonName; the issued certificate will not identify a host.")
        }

        val repeated = dnsNames.filterNot { it.contains("{{") }.groupingBy { it }.eachCount().filterValues { it > 1 }.keys
        if (repeated.isNotEmpty()) {
            findings += finding(resource, "dnsNames", "duplicate-dns-names", "dnsNames repeats ${repeated.joinToString()}; cert-manager 1.22 and later reject duplicate names.")
        }

        val duration = durationMillis(spec.string("duration") ?: "2160h")
        val renewBefore = spec.string("renewBefore")?.let(::durationMillis)
        if (duration != null && duration < 60 * 60 * 1000) {
            findings += finding(resource, "duration", "duration-too-short", "Certificate duration is shorter than cert-manager's one-hour minimum.")
        }
        if (renewBefore != null && renewBefore < 5 * 60 * 1000) {
            findings += finding(resource, "renewBefore", "renew-before-too-short", "renewBefore is shorter than cert-manager's five-minute minimum.")
        }
        if (duration != null && renewBefore != null && renewBefore >= duration) {
            findings += finding(resource, "renewBefore", "renew-before-duration", "renewBefore must be shorter than duration.")
        }
        val explicitDuration = spec.string("duration")
        if (explicitDuration != null && duration != null && duration > 200L * 24 * 60 * 60 * 1000) {
            findings += finding(resource, "duration", "sc081-lifetime-limit", "Public TLS certificates issued since 15 March 2026 must not exceed 200 days under CA/B Forum SC-081.")
        } else if (explicitDuration != null && duration != null && duration > 47L * 24 * 60 * 60 * 1000) {
            findings += finding(resource, "duration", "sc081-automation", "SC-081 reduces the public TLS maximum to 100 days on 15 March 2027 and 47 days on 15 March 2029; ensure automated renewal and an appropriate renewBefore.", CertManagerFinding.Severity.INFO)
        }

        val privateKey = spec.mapping("privateKey")
        val algorithm = privateKey?.string("algorithm") ?: "RSA"
        val size = privateKey?.int("size")
        if (!resource.dynamic && algorithm !in setOf("RSA", "ECDSA", "Ed25519", "MLDSA")) {
            findings += finding(resource, "algorithm", "unsupported-key-algorithm", "Private-key algorithm $algorithm is not supported by cert-manager.")
        } else if (algorithm == "RSA" && size != null && size < 2048) {
            findings += finding(resource, "size", "weak-rsa-key", "RSA private key size $size is weak; use at least 2048 bits.")
        } else if (algorithm == "ECDSA" && size != null && size !in setOf(256, 384, 521)) {
            findings += finding(resource, "size", "unsupported-ecdsa-size", "ECDSA key size must be 256, 384, or 521 bits.")
        } else if (algorithm == "MLDSA" && size != null && size !in setOf(44, 65, 87)) {
            findings += finding(resource, "size", "unsupported-mldsa-size", "ML-DSA key size must be 44, 65, or 87 (the ML-DSA parameter set).")
        }
        if (privateKey?.string("rotationPolicy") == "Never") {
            findings += finding(resource, "rotationPolicy", "rotation-policy-never", "rotationPolicy: Never reuses the private key; Always is safer and is the current cert-manager default.", CertManagerFinding.Severity.INFO)
        }

        if (complete) {
            validateIssuerRef(resource, workspace, findings)
            validateTlsHosts(resource, workspace, dnsNames, commonName, findings)
        }
        return findings
    }

    private fun issuer(resource: CertManagerResource, workspace: List<CertManagerResource>, complete: Boolean): List<CertManagerFinding> {
        val spec = resource.spec ?: return emptyList()
        val findings = mutableListOf<CertManagerFinding>()
        val acme = spec.mapping("acme")
        acme?.sequence("solvers")?.items?.forEach { item ->
            val solver = item.value as? YAMLMapping ?: return@forEach
            val http01 = solver.mapping("http01")
            val ingress = http01?.mapping("ingress")
            if (ingress != null) {
                val selectors = listOf("ingressClassName", "class", "name").mapNotNull(ingress::string)
                if (selectors.isEmpty() && !resource.dynamic) findings += finding(resource, "http01", "http01-ingress-class", "HTTP-01 ingress solver has no ingressClassName, class, or name; select the intended ingress controller.")
                if (selectors.size > 1) findings += finding(resource, "http01", "http01-ingress-class-conflict", "HTTP-01 ingress solver should set only one of ingressClassName, class, or name.")
            }
            val dns01 = solver.mapping("dns01")
            listOf("cloudflare", "akamai", "digitalocean").forEach { provider ->
                val config = dns01?.mapping(provider)
                if (config != null && !config.containsSecretRef() && !resource.dynamic) {
                    findings += finding(resource, provider, "dns01-secret-ref", "$provider DNS-01 solver has no Secret reference for provider credentials.")
                }
            }
        }

        val secretName = spec.mapping("ca")?.string("secretName")
        if (complete && secretName != null && !secretName.contains("{{")) {
            val found = workspace.any {
                it.namespace == resource.namespace && (
                    it.kind == "Secret" && it.name == secretName ||
                        // cert-manager itself creates the Secret of a CA bootstrapped with a Certificate.
                        it.apiVersion == CERT_MANAGER_API_VERSION && it.kind == "Certificate" && it.spec?.string("secretName") == secretName
                    )
            }
            if (!found) findings += finding(resource, "secretName", "ca-secret-not-found", "CA signing Secret $secretName was not found in namespace ${resource.namespace}.")
        }
        return findings
    }

    private fun validateIssuerRef(resource: CertManagerResource, workspace: List<CertManagerResource>, findings: MutableList<CertManagerFinding>) {
        val ref = resource.spec?.mapping("issuerRef") ?: return
        val name = ref.string("name") ?: return
        val kind = ref.string("kind") ?: "Issuer"
        val group = ref.string("group") ?: "cert-manager.io"
        if (resource.dynamic || group != "cert-manager.io" || kind !in setOf("Issuer", "ClusterIssuer")) return
        val found = workspace.any { it.apiVersion == CERT_MANAGER_API_VERSION && it.kind == kind && it.name == name && (kind == "ClusterIssuer" || it.namespace == resource.namespace) }
        if (!found) findings += finding(resource, "issuerRef", "issuer-not-found", "$kind $name was not found${if (kind == "Issuer") " in namespace ${resource.namespace}" else " in the project"}.")
    }

    private fun validateTlsHosts(resource: CertManagerResource, workspace: List<CertManagerResource>, dnsNames: List<String>, commonName: String?, findings: MutableList<CertManagerFinding>) {
        val secretName = resource.spec?.string("secretName") ?: return
        if (resource.dynamic) return
        val expected = linkedSetOf<String>()
        workspace.filter { it.namespace == resource.namespace }.forEach { item ->
            when (item.kind) {
                "Ingress" -> item.spec?.sequence("tls")?.items?.forEach { tlsItem ->
                    val tls = tlsItem.value as? YAMLMapping ?: return@forEach
                    if (tls.string("secretName") == secretName) expected += tls.strings("hosts")
                }
                "Gateway" -> item.spec?.sequence("listeners")?.items?.forEach { listenerItem ->
                    val listener = listenerItem.value as? YAMLMapping ?: return@forEach
                    val hostname = listener.string("hostname") ?: return@forEach
                    val refs = listener.mapping("tls")?.sequence("certificateRefs")?.items.orEmpty()
                    if (refs.any { refItem ->
                            val ref = refItem.value as? YAMLMapping
                            ref?.string("name") == secretName && (ref.string("kind") ?: "Secret") == "Secret"
                        }) expected += hostname
                }
            }
        }
        val actual = dnsNames + listOfNotNull(commonName)
        val missing = expected.filter { host -> actual.none { covers(it, host) } && !host.contains("{{") }
        if (missing.isNotEmpty()) findings += finding(resource, "dnsNames", "secret-host-mismatch", "Certificate does not cover ${missing.joinToString()}, used with Secret $secretName by an Ingress or Gateway.")
    }

    private fun finding(resource: CertManagerResource, key: String, code: String, message: String, severity: CertManagerFinding.Severity = CertManagerFinding.Severity.WARNING): CertManagerFinding =
        CertManagerFinding(code, message, severity, resource.mapping.findKey(key)?.key ?: resource.mapping)

    private fun durationMillis(value: String): Long? {
        val regex = Regex("(-?\\d+(?:\\.\\d+)?)(ns|us|µs|ms|s|m|h)")
        var consumed = 0
        var total = 0.0
        val factors = mapOf("ns" to 0.000001, "us" to 0.001, "µs" to 0.001, "ms" to 1.0, "s" to 1000.0, "m" to 60000.0, "h" to 3600000.0)
        regex.findAll(value).forEach { match ->
            if (match.range.first != consumed) return null
            total += match.groupValues[1].toDouble() * factors.getValue(match.groupValues[2])
            consumed = match.range.last + 1
        }
        return if (consumed == value.length && consumed > 0) total.toLong() else null
    }

    private fun covers(pattern: String, host: String): Boolean {
        if (pattern == host) return true
        if (!pattern.startsWith("*.")) return false
        val suffix = pattern.removePrefix("*.")
        return host.endsWith(".$suffix") && host.split('.').size == suffix.split('.').size + 1
    }
}

class CertManagerInspection : LocalInspectionTool() {
    override fun checkFile(file: PsiFile, manager: InspectionManager, isOnTheFly: Boolean): Array<ProblemDescriptor>? {
        val yaml = file as? YAMLFile ?: return null
        val local = CertManagerYaml.resources(yaml)
        if (local.isEmpty()) return null
        val workspace = projectResources(file.project, yaml)
        return CertManagerValidator.validate(local, workspace, !DumbService.isDumb(file.project)).map { finding ->
            manager.createProblemDescriptor(
                finding.element,
                finding.message,
                true,
                LocalQuickFix.EMPTY_ARRAY,
                if (finding.severity == CertManagerFinding.Severity.WARNING) ProblemHighlightType.WARNING else ProblemHighlightType.WEAK_WARNING,
            )
        }.toTypedArray()
    }

    private fun projectResources(project: Project, current: YAMLFile): List<CertManagerResource> {
        val resources = CertManagerYaml.allResources(current).toMutableList()
        if (DumbService.isDumb(project)) return resources
        val scope = GlobalSearchScope.projectScope(project)
        val currentFile = current.virtualFile
        val files = (FilenameIndex.getAllFilesByExt(project, "yaml", scope) + FilenameIndex.getAllFilesByExt(project, "yml", scope)).distinct()
        files.filter { it != currentFile }.forEach { virtualFile ->
            val yaml = PsiManager.getInstance(project).findFile(virtualFile) as? YAMLFile ?: return@forEach
            resources += CertManagerYaml.allResources(yaml)
        }
        return resources
    }

    companion object {
        const val SHORT_NAME = "CertManagerValidation"
    }
}

class CertManagerDocumentationProvider : AbstractDocumentationProvider() {
    override fun generateDoc(element: PsiElement?, originalElement: PsiElement?): String? =
        CertManagerYaml.resourceAt(originalElement ?: element)?.let(::documentation)

    override fun generateHoverDoc(element: PsiElement, originalElement: PsiElement?): String? =
        CertManagerYaml.resourceAt(originalElement ?: element)?.let(::documentation)

    private fun documentation(resource: CertManagerResource): String {
        val name = escape(resource.name)
        val spec = resource.spec
        if (resource.kind == "Certificate" || resource.kind == "CertificateRequest") {
            val names = spec?.strings("dnsNames").orEmpty().ifEmpty { listOfNotNull(spec?.string("commonName")) }.ifEmpty { listOf("(none)") }
            val duration = spec?.string("duration") ?: "2160h (90 days, cert-manager default)"
            val key = spec?.mapping("privateKey")
            val algorithm = key?.string("algorithm") ?: "RSA"
            val size = key?.int("size") ?: if (algorithm == "RSA") 2048 else null
            val rotation = key?.string("rotationPolicy") ?: "Always (cert-manager default)"
            val issuer = spec?.mapping("issuerRef")?.string("name") ?: "(not set)"
            val readOnly = if (resource.kind == "CertificateRequest") "<p><i>Read-only request preview; CertView does not modify CertificateRequests.</i></p>" else ""
            return "<h3>${resource.kind} $name</h3><p>Will request a certificate for: ${names.joinToString { "<code>${escape(it)}</code>" }}</p><p>Validity: <code>${escape(duration)}</code></p><p>Key: <code>${escape(algorithm)}${size?.let { " $it" } ?: ""}</code>, rotation <code>${escape(rotation)}</code></p><p>Issuer: <code>${escape(issuer)}</code></p>$readOnly"
        }
        val type = when {
            spec?.mapping("acme") != null -> "ACME"
            spec?.mapping("ca") != null -> "CA"
            spec?.mapping("selfSigned") != null -> "SelfSigned"
            else -> spec?.keyValues?.firstOrNull()?.keyText?.replaceFirstChar(Char::uppercase) ?: "Unknown"
        }
        val detail = when (type) {
            "ACME" -> "<p>Server: <code>${escape(spec?.mapping("acme")?.string("server") ?: "(not set)")}</code></p>"
            "CA" -> "<p>Signing Secret: <code>${escape(spec?.mapping("ca")?.string("secretName") ?: "(not set)")}</code></p>"
            "SelfSigned" -> "<p>Certificates are signed by their own private key.</p>"
            else -> "<p>Schema help is available; semantic diagnostics for this issuer type are not enabled yet.</p>"
        }
        return "<h3>${resource.kind} $name</h3><p>Type: <b>${escape(type)}</b></p>$detail"
    }

    private fun escape(value: String): String = StringUtil.escapeXmlEntities(value)
}

class CertManagerJsonSchemaProviderFactory : JsonSchemaProviderFactory, DumbAware {
    override fun getProviders(project: Project): List<JsonSchemaFileProvider> = listOf(Provider())

    private class Provider : JsonSchemaFileProvider {
        override fun isAvailable(file: VirtualFile): Boolean = file.extension.equals("yaml", true) || file.extension.equals("yml", true)
        override fun getName(): String = "cert-manager v1.22.0"
        override fun getSchemaFile(): VirtualFile =
            requireNotNull(JsonSchemaProviderFactory.getResourceFile(CertManagerJsonSchemaProviderFactory::class.java, "/catalog/cert-manager/v1.22.0/schema.json"))
        override fun getSchemaType(): SchemaType = SchemaType.embeddedSchema
        override fun isUserVisible(): Boolean = false
    }
}

private fun YAMLMapping.key(key: String): YAMLKeyValue? = getKeyValueByKey(key)
private fun YAMLMapping.mapping(key: String): YAMLMapping? = key(key)?.value as? YAMLMapping
private fun YAMLMapping.sequence(key: String): YAMLSequence? = key(key)?.value as? YAMLSequence
private fun YAMLMapping.string(key: String): String? = (key(key)?.value as? YAMLScalar)?.textValue?.trim()?.takeIf(String::isNotEmpty)
private fun YAMLMapping.int(key: String): Int? = string(key)?.toIntOrNull()
private fun YAMLMapping.boolean(key: String): Boolean? = string(key)?.toBooleanStrictOrNull()
private fun YAMLMapping.strings(key: String): List<String> = sequence(key)?.items.orEmpty().mapNotNull { (it.value as? YAMLScalar)?.textValue?.trim()?.takeIf(String::isNotEmpty) }

private fun YAMLMapping.findKey(key: String): YAMLKeyValue? {
    getKeyValueByKey(key)?.let { return it }
    keyValues.forEach { item ->
        when (val value: YAMLValue? = item.value) {
            is YAMLMapping -> value.findKey(key)?.let { return it }
            is YAMLSequence -> value.items.forEach { sequenceItem -> (sequenceItem.value as? YAMLMapping)?.findKey(key)?.let { return it } }
        }
    }
    return null
}

private fun YAMLMapping.containsSecretRef(): Boolean = keyValues.any { item ->
    item.keyText.contains(Regex("secret.*ref", RegexOption.IGNORE_CASE)) || when (val value = item.value) {
        is YAMLMapping -> value.containsSecretRef()
        is YAMLSequence -> value.items.any { (it.value as? YAMLMapping)?.containsSecretRef() == true }
        else -> false
    }
}

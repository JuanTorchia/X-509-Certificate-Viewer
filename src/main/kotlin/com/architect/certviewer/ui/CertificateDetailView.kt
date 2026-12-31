package com.architect.certviewer.ui

import com.architect.certviewer.asn1.Asn1Node
import com.architect.certviewer.asn1.Asn1Tree
import com.architect.certviewer.asn1.DerException
import com.architect.certviewer.asn1.Oids
import com.architect.certviewer.model.CertificateFields
import com.architect.certviewer.model.CertificateRelations
import com.architect.certviewer.model.CertificateRole
import com.architect.certviewer.model.ChromeP256
import com.architect.certviewer.model.CertificateRequest
import com.architect.certviewer.model.P256CaDependency
import com.architect.certviewer.model.Validity
import com.architect.certviewer.model.ValidityLevel
import com.architect.certviewer.model.ValiditySummary
import com.architect.certviewer.rating.RatingPrompt
import com.architect.certviewer.settings.CertViewSettings
import com.architect.certviewer.settings.Pkcs12Algorithms
import com.architect.certviewer.bundle.BundleFinding
import com.architect.certviewer.bundle.BundleSeverity
import com.architect.certviewer.remote.FetchedChain
import com.architect.certviewer.remote.FetchedChainReport
import com.architect.certviewer.remote.ReportStatus
import com.architect.certviewer.revocation.RevocationResult
import com.architect.certviewer.revocation.RevocationStatus
import com.intellij.openapi.util.text.StringUtil
import com.intellij.icons.AllIcons
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.ide.CopyPasteManager
import com.intellij.ui.JBColor
import com.intellij.ui.RelativeFont
import com.intellij.ui.components.ActionLink
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.components.panels.VerticalLayout
import com.intellij.ui.treeStructure.Tree
import com.intellij.util.ui.tree.TreeUtil
import com.intellij.ide.BrowserUtil
import com.intellij.util.ui.FormBuilder
import com.intellij.util.ui.JBUI
import com.intellij.util.ui.UIUtil
import java.awt.*
import java.awt.datatransfer.StringSelection
import java.awt.geom.RoundRectangle2D
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.MessageDigest
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.*
import java.util.concurrent.atomic.AtomicInteger
import javax.swing.Icon
import javax.swing.JComponent
import javax.swing.JPanel
import javax.swing.LayoutFocusTraversalPolicy
import javax.swing.tree.DefaultMutableTreeNode
import javax.swing.tree.DefaultTreeModel
import javax.swing.SwingConstants
import javax.swing.JProgressBar

class CertificateDetailView {
    val content: JPanel = JPanel(BorderLayout())
    private val scrollContent = JPanel(BorderLayout())

    /** Takes the focus when the editor opens. It must be inside [content]: Tab from [content] itself leaves its focus cycle. */
    val focusTarget = JBScrollPane(scrollContent)
    private val statusLabel = JBLabel("No certificate loaded").apply {
        font = font.deriveFont(Font.BOLD, 18f)
        foreground = UIUtil.getLabelForeground()
        border = JBUI.Borders.empty(10, 5, 20, 5)
    }

    init {
        content.border = JBUI.Borders.empty(20)
        content.background = UIUtil.getPanelBackground()
        
        focusTarget.apply {
            border = JBUI.Borders.empty()
            viewport.background = UIUtil.getPanelBackground()
        }
        
        scrollContent.background = UIUtil.getPanelBackground()
        scrollContent.border = JBUI.Borders.emptyRight(10)
        
        content.add(focusTarget, BorderLayout.CENTER)
        content.add(createFooter(), BorderLayout.SOUTH)

        // The IDE's editor panel answers every Tab with the editor's preferred component, so without its own
        // focus cycle no link in the viewer can be reached with the keyboard.
        content.isFocusCycleRoot = true
        content.focusTraversalPolicy = LayoutFocusTraversalPolicy()
    }

    // Outside the scroll pane, so it stays in place while a file loads and when it cannot be read.
    private fun createFooter(): JPanel = JPanel(FlowLayout(FlowLayout.LEADING, 0, 0)).apply {
        isOpaque = false
        border = JBUI.Borders.emptyTop(10)
        add(footerLink("Report a problem", RatingPrompt.NEW_ISSUE_URL))
        add(RelativeFont.SMALL.install(JBLabel(" · ").apply { foreground = JBUI.CurrentTheme.ContextHelp.FOREGROUND }))
        add(footerLink("Star on GitHub", RatingPrompt.REPO_URL))
    }

    private fun footerLink(text: String, url: String): ActionLink =
        RelativeFont.SMALL.install(ActionLink(text) { BrowserUtil.browse(url) }.apply { toolTipText = url })

    // Loading placeholders are posted from the EDT and results from a pooled thread, possibly under different
    // modality states, so they can arrive out of order. Each update carries the load it belongs to: a result
    // wins over the placeholder of the same load, and nothing older replaces something newer.
    private val requested = AtomicInteger()
    private var rendered = 0

    private fun render(token: Int, isResult: Boolean, update: () -> Unit) {
        ApplicationManager.getApplication().invokeLater({
            if (token > rendered || (isResult && token == rendered)) {
                rendered = token
                update()
            }
        }, ModalityState.any())
    }

    /** Placeholder shown while the file is read and parsed off the EDT. */
    fun displayLoading() {
        render(requested.incrementAndGet(), isResult = false) {
            statusLabel.text = "Loading certificate..."
            statusLabel.foreground = UIUtil.getLabelForeground()
            scrollContent.removeAll()

            val loadingPanel = JPanel(BorderLayout())
            loadingPanel.isOpaque = false
            loadingPanel.add(statusLabel, BorderLayout.WEST)

            scrollContent.add(loadingPanel, BorderLayout.NORTH)
            content.revalidate()
            content.repaint()
        }
    }

    fun displayCertificates(
        certs: List<X509Certificate>,
        bundleFindings: List<BundleFinding> = emptyList(),
        onReorderChain: (() -> Unit)? = null,
        onForgetPassword: (() -> Unit)? = null,
        connection: FetchedChain? = null,
        onSavePem: (() -> Unit)? = null,
        keystoreAlgorithms: Pkcs12Algorithms? = null,
        emptyKeystore: Boolean = false,
        revocation: List<RevocationResult>? = null,
        onCheckRevocation: (() -> Unit)? = null,
    ) {
        val banners = mutableListOf<() -> JComponent>()
        if (connection != null) banners += { createConnectionBanner(connection, onSavePem) }
        Validity.summarize(certs, expiringDays = CertViewSettings.getInstance().state.expiringDays)?.let { summary -> banners += { createValidityBanner(summary) } }
        if (bundleFindings.isNotEmpty()) banners += { createBundleReviewBanner(bundleFindings, onReorderChain) }
        val p256 = ChromeP256.dependencies(certs)
        if (p256.isNotEmpty()) banners += { createP256Banner(certs, p256) }
        if (emptyKeystore) banners += { createEmptyKeystoreBanner(isPkcs12 = keystoreAlgorithms != null) }
        if (onForgetPassword != null) {
            banners += {
                linkRow("The keystore password is remembered in the IDE password safe.", "Forget password", onForgetPassword)
            }
        }
        if (keystoreAlgorithms != null) banners += { createPkcs12Banner(keystoreAlgorithms) }
        if (revocation == null && onCheckRevocation != null) {
            banners += { linkRow("Revocation status is not checked automatically. This sends certificate identifiers or downloads a CRL.", "Check revocation status", onCheckRevocation) }
        } else if (revocation != null) {
            banners += { createRevocationBanner(revocation) }
        }
        val relations = CertificateRelations.of(certs)
        showPage(
            "Certificate Analysis",
            banners,
            certs.mapIndexed { index, cert -> { createCertificateCard(cert, relations[index].role, revocation?.getOrNull(index)) } },
            arrowAfter = { relations[it].issuedByNext },
        )
    }

    fun displayRequests(requests: List<CertificateRequest>) {
        showPage("Certificate Signing Request", emptyList(), requests.map { request -> { createRequestCard(request) } })
    }

    fun displayRevocationLists(crls: List<X509CRL>) {
        showPage("Certificate Revocation List", emptyList(), crls.map { crl -> { createCrlCard(crl) } })
    }

    // Components are created on the EDT, hence the factories.
    private fun showPage(title: String, banners: List<() -> JComponent>, cards: List<() -> JComponent>, arrowAfter: (Int) -> Boolean = { false }) {
        render(requested.get(), isResult = true) {
            scrollContent.removeAll()
            statusLabel.text = title
            statusLabel.foreground = UIUtil.getLabelForeground()

            val headerPanel = JPanel(BorderLayout())
            headerPanel.isOpaque = false
            headerPanel.add(statusLabel, BorderLayout.WEST)

            val supportLink = ActionLink("Support this Plugin").apply {
                addActionListener {
                    BrowserUtil.browse("https://github.com/sponsors/JuanTorchia")
                }
                icon = AllIcons.Actions.Suspend
            }.apply {
                font = font.deriveFont(Font.BOLD, 12f)
                foreground = JBColor.RED
                border = JBUI.Borders.empty(12, 0, 18, 5)
            }
            headerPanel.add(supportLink, BorderLayout.EAST)
            if (banners.isNotEmpty()) {
                val bannerStack = JPanel(VerticalLayout(0))
                bannerStack.isOpaque = false
                banners.forEach { bannerStack.add(it()) }
                headerPanel.add(bannerStack, BorderLayout.SOUTH)
            }

            val mainPanel = JPanel(BorderLayout())
            mainPanel.isOpaque = false
            mainPanel.add(headerPanel, BorderLayout.NORTH)

            val contentPanel = JPanel(GridBagLayout())
            contentPanel.isOpaque = false
            val gbc = GridBagConstraints().apply {
                gridx = 0
                gridy = 0
                weightx = 1.0
                fill = GridBagConstraints.HORIZONTAL
                insets = JBUI.insets(0, 0, 15, 0)
            }

            cards.forEachIndexed { index, card ->
                contentPanel.add(card(), gbc)
                gbc.gridy++

                if (arrowAfter(index)) {
                    val arrowLabel = JBLabel(AllIcons.General.ArrowDown).apply {
                        horizontalAlignment = SwingConstants.CENTER
                        foreground = JBColor.GRAY
                        border = JBUI.Borders.empty(5, 0, 20, 0)
                    }
                    contentPanel.add(arrowLabel, gbc)
                    gbc.gridy++
                }
            }

            mainPanel.add(contentPanel, BorderLayout.CENTER)
            scrollContent.add(mainPanel, BorderLayout.NORTH)
            content.revalidate()
            content.repaint()
        }
    }

    private fun createValidityBanner(summary: ValiditySummary): JPanel {
        val (icon, background) = when (summary.level) {
            ValidityLevel.EXPIRED -> AllIcons.General.Error to JBColor(Color(255, 235, 235), Color(70, 40, 40))
            ValidityLevel.NOT_YET_VALID, ValidityLevel.EXPIRING -> AllIcons.General.Warning to JBColor(Color(255, 248, 230), Color(58, 52, 38))
            ValidityLevel.VALID -> AllIcons.General.InspectionsOK to JBColor(Color(235, 248, 235), Color(38, 55, 40))
        }
        return bannerOf(background, JBLabel("<html>${StringUtil.escapeXmlEntities(summary.message)}</html>", icon, SwingConstants.LEADING).apply {
            setAllowAutoWrapping(true)
        })
    }

    private fun linkRow(text: String, link: String, action: () -> Unit): JPanel {
        val row = JPanel(BorderLayout(8, 0))
        row.isOpaque = false
        row.add(JBLabel(text, AllIcons.General.Information, SwingConstants.LEADING), BorderLayout.CENTER)
        row.add(ActionLink(link) { action() }, BorderLayout.EAST)
        return bannerOf(JBColor(Color(240, 244, 250), Color(45, 50, 58)), row)
    }

    private fun createEmptyKeystoreBanner(isPkcs12: Boolean): JPanel {
        val rows = JPanel(VerticalLayout(6)).apply { isOpaque = false }
        rows.add(JBLabel("<html>$EMPTY_KEYSTORE</html>", AllIcons.General.Warning, SwingConstants.LEADING).apply { setAllowAutoWrapping(true) })
        if (isPkcs12) {
            rows.add(JBLabel("<html>$UNMARKED_CERTIFICATES</html>").apply { setAllowAutoWrapping(true) })
            rows.add(createCopyableLabel("openssl pkcs12 -export -nokeys -jdktrust anyExtendedKeyUsage -in ca.pem -out truststore.p12"))
            rows.add(createCopyableLabel("keytool -importcert -alias ca -file ca.pem -keystore truststore.p12 -storetype PKCS12"))
        }
        return bannerOf(JBColor(Color(255, 248, 230), Color(58, 52, 38)), rows)
    }

    private fun createPkcs12Banner(algorithms: Pkcs12Algorithms): JPanel {
        val rows = JPanel(VerticalLayout(6)).apply { isOpaque = false }
        rows.add(JBLabel("PKCS#12 encryption: ${algorithms.encryption.joinToString().ifEmpty { "unencrypted certificate bags" }}"))
        rows.add(JBLabel("Integrity MAC: ${algorithms.mac ?: "not present"}"))
        if (algorithms.legacy) {
            rows.add(JBLabel("<html>Legacy RC2-40/3DES/SHA-1 is readable by CertView. OpenSSL 3 may report <code>error:0308010C unsupported</code>.</html>"))
            rows.add(createCopyableLabel("openssl pkcs12 -legacy -in legacy.p12 -out bundle.pem -nodes"))
            rows.add(createCopyableLabel("openssl pkcs12 -export -in bundle.pem -out modern.p12 -name migrated -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg SHA256"))
            rows.add(JBLabel("bundle.pem contains an unencrypted private key; protect and remove it after re-encoding.").apply { foreground = JBColor.ORANGE })
        }
        return bannerOf(JBColor(Color(240, 244, 250), Color(45, 50, 58)), rows)
    }

    private fun createRevocationBanner(results: List<RevocationResult>): JPanel {
        val rows = JPanel(VerticalLayout(6)).apply { isOpaque = false }
        rows.add(JBLabel("Revocation status (explicit network check)").apply { font = font.deriveFont(Font.BOLD) })
        results.forEachIndexed { index, item ->
            val icon = when (item.status) {
                RevocationStatus.GOOD -> AllIcons.General.InspectionsOK
                RevocationStatus.REVOKED -> AllIcons.General.Error
                RevocationStatus.UNKNOWN -> AllIcons.General.Warning
            }
            rows.add(JBLabel("Certificate ${index + 1}: ${item.status} via ${item.method} — ${item.detail}", icon, SwingConstants.LEADING))
        }
        val background = if (results.any { it.status == RevocationStatus.REVOKED }) JBColor(Color(255, 235, 235), Color(70, 40, 40)) else JBColor(Color(240, 244, 250), Color(45, 50, 58))
        return bannerOf(background, rows)
    }

    private fun bannerOf(background: Color, body: JComponent): JPanel {
        val banner = RoundedPanel(12)
        banner.background = background
        banner.border = JBUI.Borders.empty(12, 16)
        banner.add(body, BorderLayout.CENTER)
        val wrapper = JPanel(BorderLayout())
        wrapper.isOpaque = false
        wrapper.border = JBUI.Borders.emptyBottom(15)
        wrapper.add(banner, BorderLayout.CENTER)
        return wrapper
    }

    private fun createConnectionBanner(chain: FetchedChain, onSavePem: (() -> Unit)?): JPanel {
        val rows = JPanel(GridBagLayout())
        rows.isOpaque = false
        val gbc = GridBagConstraints().apply {
            gridx = 0
            gridy = 0
            weightx = 1.0
            fill = GridBagConstraints.HORIZONTAL
            anchor = GridBagConstraints.WEST
            insets = JBUI.insetsBottom(6)
        }
        fun row(text: String, icon: Icon) {
            rows.add(JBLabel("<html>${StringUtil.escapeXmlEntities(text)}</html>", icon, SwingConstants.LEADING).apply { setAllowAutoWrapping(true) }, gbc)
            gbc.gridy++
        }
        rows.add(JBLabel("Fetched from ${chain.target.display}").apply { font = font.deriveFont(Font.BOLD) }, gbc)
        gbc.gridy++
        FetchedChainReport.lines(chain).forEach { line ->
            row(line.text, when (line.status) {
                ReportStatus.OK -> AllIcons.General.InspectionsOK
                ReportStatus.PROBLEM -> AllIcons.General.Error
                ReportStatus.INFO -> AllIcons.General.Information
            })
        }
        if (onSavePem != null) rows.add(ActionLink("Save as PEM...") { onSavePem() }, gbc)
        val trusted = chain.trust.trusted && chain.hostname.matches
        val background = if (trusted) JBColor(Color(240, 244, 250), Color(45, 50, 58)) else JBColor(Color(255, 235, 235), Color(70, 40, 40))
        return bannerOf(background, rows)
    }

    private fun createP256Banner(certs: List<X509Certificate>, dependencies: List<P256CaDependency>): JPanel {
        val now = Instant.now()
        val rows = JPanel(VerticalLayout(6)).apply { isOpaque = false }
        rows.add(JBLabel("Chrome P-256 CA distrust (Chrome Root Program, CCADB 2026-12-04)").apply { font = font.deriveFont(Font.BOLD) })
        val icon = if (ChromeP256.enforced(now)) AllIcons.General.Error else AllIcons.General.Warning
        dependencies.forEach { dependency ->
            val text = "${Validity.label(certs[dependency.index])}: ${ChromeP256.message(dependency, now)}"
            rows.add(JBLabel("<html>${StringUtil.escapeXmlEntities(text)}</html>", icon, SwingConstants.LEADING).apply { setAllowAutoWrapping(true) })
        }
        return bannerOf(JBColor(Color(255, 248, 230), Color(58, 52, 38)), rows)
    }

    private fun createBundleReviewBanner(findings: List<BundleFinding>, onReorderChain: (() -> Unit)?): JPanel {
        val rows = JPanel(GridBagLayout())
        rows.isOpaque = false
        val gbc = GridBagConstraints().apply {
            gridx = 0
            gridy = 0
            weightx = 1.0
            fill = GridBagConstraints.HORIZONTAL
            anchor = GridBagConstraints.WEST
            insets = JBUI.insetsBottom(6)
        }
        rows.add(JBLabel("PEM bundle review").apply { font = font.deriveFont(Font.BOLD) }, gbc)
        findings.forEach { finding ->
            gbc.gridy++
            val icon = when (finding.severity) {
                BundleSeverity.ERROR -> AllIcons.General.Error
                BundleSeverity.WARNING -> AllIcons.General.Warning
                BundleSeverity.INFO -> AllIcons.General.Information
            }
            rows.add(JBLabel("<html>${StringUtil.escapeXmlEntities(finding.message)}</html>", icon, SwingConstants.LEADING).apply {
                setAllowAutoWrapping(true)
            }, gbc)
        }
        if (onReorderChain != null) {
            gbc.gridy++
            rows.add(ActionLink("Reorder chain") { onReorderChain() }, gbc)
        }
        return bannerOf(JBColor(Color(255, 248, 230), Color(58, 52, 38)), rows)
    }

    private fun createCertificateCard(cert: X509Certificate, role: CertificateRole, revocation: RevocationResult? = null): JPanel {
        val rows = CertificateFields.of(cert).toMutableList()
        revocation?.let {
            rows += "Revocation" to "${it.status} via ${it.method}: ${it.detail}"
            rows += "Revocation Checked" to Validity.date(it.checkedAt)
        }
        val status = getStatusInfo(cert)
        return createCard(
            role.title,
            RoundedBadge(status.text, status.icon, status.color),
            rows,
            createValidityProgress(cert),
            cert.encoded,
        )
    }

    private fun createRequestCard(request: CertificateRequest): JPanel {
        val rows = mutableListOf<Pair<String, String>>()
        rows += "Subject" to request.subject.name.ifEmpty { "(empty)" }
        rows += "Public Key" to request.publicKeyDescription
        rows += "Signature" to request.signatureAlgorithm
        if (request.subjectAlternativeNames.isNotEmpty()) rows += "Subject Alt Names" to request.subjectAlternativeNames.joinToString(", ")
        rows += "SHA-256" to sha256(request.encoded)

        val badge = when (request.signatureValid) {
            true -> RoundedBadge("Signature OK", AllIcons.General.InspectionsOK, Color(80, 200, 80))
            false -> RoundedBadge("Bad Signature", AllIcons.General.Error, UIUtil.getErrorForeground())
            null -> RoundedBadge("Signature Not Checked", AllIcons.General.Information, JBColor.GRAY)
        }
        return createCard("Signing Request", badge, rows, null, request.encoded)
    }

    private fun createCrlCard(crl: X509CRL): JPanel {
        val revoked = crl.revokedCertificates.orEmpty().sortedBy { it.revocationDate }
        val rows = mutableListOf<Pair<String, String>>()
        rows += "Issuer" to crl.issuerX500Principal.name
        rows += "This Update" to Validity.date(crl.thisUpdate.toInstant())
        crl.nextUpdate?.let { rows += "Next Update" to Validity.date(it.toInstant()) }
        rows += "Signature" to (Oids.signatureAlgorithm(crl.sigAlgOID) ?: crl.sigAlgName)
        rows += "Revoked" to "${revoked.size} ${if (revoked.size == 1) "certificate" else "certificates"}"
        revoked.take(MAX_REVOKED_ROWS).forEach { entry ->
            val reason = entry.revocationReason?.let { " ($it)" } ?: ""
            rows += "  Serial ${entry.serialNumber.toString(16).uppercase()}" to "${Validity.date(entry.revocationDate.toInstant())}$reason"
        }
        if (revoked.size > MAX_REVOKED_ROWS) rows += "" to "… and ${revoked.size - MAX_REVOKED_ROWS} more"
        rows += "SHA-256" to sha256(crl.encoded)

        val stale = crl.nextUpdate?.before(Date()) == true
        val badge = if (stale) {
            RoundedBadge("Past Next Update", AllIcons.General.Warning, JBColor.ORANGE)
        } else {
            RoundedBadge("Current", AllIcons.General.InspectionsOK, Color(80, 200, 80))
        }
        return createCard("Revocation List", badge, rows, null, crl.encoded)
    }

    private fun createCard(title: String, badge: JComponent, rows: List<Pair<String, String>>, footer: JComponent?, der: ByteArray): JPanel {
        val card = RoundedPanel(16)
        card.background = if (JBColor.isBright()) Color(245, 247, 249) else Color(43, 45, 48)
        card.border = JBUI.Borders.empty(20)

        val header = JPanel(BorderLayout())
        header.isOpaque = false
        header.add(JBLabel(title).apply { font = font.deriveFont(Font.BOLD, 14f) }, BorderLayout.WEST)
        header.add(badge, BorderLayout.EAST)
        header.border = JBUI.Borders.emptyBottom(15)
        val treeHolder = JPanel(BorderLayout())
        treeHolder.isOpaque = false
        header.add(createAsn1Toggle(der, treeHolder).apply { border = JBUI.Borders.emptyTop(6) }, BorderLayout.SOUTH)

        val detailsPanel = JPanel(GridBagLayout())
        detailsPanel.isOpaque = false
        val dGbc = GridBagConstraints().apply {
            gridx = 0
            gridy = 0
            anchor = GridBagConstraints.WEST
            insets = JBUI.insets(5, 0, 5, 10)
        }
        rows.forEach { (label, value) ->
            dGbc.gridx = 0
            dGbc.weightx = 0.0
            dGbc.fill = GridBagConstraints.NONE
            detailsPanel.add(JBLabel(label).apply {
                foreground = JBColor.GRAY
                font = UIUtil.getLabelFont(UIUtil.FontSize.SMALL)
            }, dGbc)
            dGbc.gridx = 1
            dGbc.weightx = 1.0
            dGbc.fill = GridBagConstraints.HORIZONTAL
            detailsPanel.add(createCopyableLabel(value), dGbc)
            dGbc.gridy++
        }

        val south = JPanel(VerticalLayout(10))
        south.isOpaque = false
        footer?.let(south::add)
        south.add(treeHolder)

        val mainContent = JPanel(BorderLayout(0, 10))
        mainContent.isOpaque = false
        mainContent.add(header, BorderLayout.NORTH)
        mainContent.add(detailsPanel, BorderLayout.CENTER)
        mainContent.add(south, BorderLayout.SOUTH)

        card.add(mainContent, BorderLayout.CENTER)
        return card
    }

    /** Collapsed by default; the tree is built only when the user opens it. The link sits in the card header, the tree below the details. */
    private fun createAsn1Toggle(der: ByteArray, treeHolder: JPanel): ActionLink {
        val toggle = ActionLink(SHOW_ASN1)
        toggle.addActionListener {
            if (treeHolder.componentCount > 0) {
                treeHolder.removeAll()
                toggle.text = SHOW_ASN1
            } else {
                treeHolder.add(createAsn1Tree(der), BorderLayout.CENTER)
                toggle.text = HIDE_ASN1
            }
            treeHolder.revalidate()
            treeHolder.repaint()
        }
        return toggle
    }

    private fun createAsn1Tree(der: ByteArray): JComponent {
        val root = try {
            Asn1Tree.build(der)
        } catch (e: DerException) {
            return JBLabel("Cannot decode ASN.1: ${e.message}").apply { foreground = UIUtil.getErrorForeground() }
        }
        fun toTreeNode(node: Asn1Node): DefaultMutableTreeNode =
            DefaultMutableTreeNode(node.label).also { treeNode -> node.children.forEach { treeNode.add(toTreeNode(it)) } }
        val tree = Tree(DefaultTreeModel(toTreeNode(root)))
        tree.isOpaque = false
        TreeUtil.expand(tree, 2)
        return tree
    }

    private fun sha256(der: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(der).joinToString(":") { "%02X".format(it) }

    private fun getStatusInfo(cert: X509Certificate): StatusInfo {
        return try {
            cert.checkValidity()
            if (cert.subjectX500Principal == cert.issuerX500Principal) {
                StatusInfo("Self-Signed", AllIcons.General.Warning, JBColor.ORANGE)
            } else {
                StatusInfo("Valid", AllIcons.General.InspectionsOK, Color(80, 200, 80))
            }
        } catch (e: CertificateExpiredException) {
            StatusInfo("Expired", AllIcons.General.Error, UIUtil.getErrorForeground())
        } catch (e: CertificateNotYetValidException) {
            StatusInfo("Not Yet Valid", AllIcons.General.Warning, JBColor.ORANGE)
        }
    }

    private data class StatusInfo(val text: String, val icon: javax.swing.Icon, val color: Color)

    private fun createValidityProgress(cert: X509Certificate): JPanel {
        val now = Date().time
        val start = cert.notBefore.time
        val end = cert.notAfter.time
        val total = end - start
        val elapsed = now - start
        
        val percentage = if (total > 0) ((elapsed.toDouble() / total.toDouble()) * 100).toInt().coerceIn(0, 100) else 100
        
        val bar = JProgressBar()
        bar.minimum = 0
        bar.maximum = 100
        bar.value = percentage
        bar.foreground = if (percentage > 90) UIUtil.getErrorForeground() else Color(100, 150, 255)
        bar.preferredSize = Dimension(bar.preferredSize.width, 6)
        
        val labelContainer = JPanel(BorderLayout())
        labelContainer.isOpaque = false
        labelContainer.add(JBLabel("${cert.notBefore.toFormattedString()} — ${cert.notAfter.toFormattedString()}").apply {
            font = UIUtil.getLabelFont(UIUtil.FontSize.SMALL)
            foreground = JBColor.GRAY
        }, BorderLayout.WEST)
        labelContainer.add(JBLabel("$percentage%").apply {
            font = UIUtil.getLabelFont(UIUtil.FontSize.SMALL).deriveFont(Font.BOLD)
            foreground = bar.foreground
        }, BorderLayout.EAST)

        val panel = JPanel(BorderLayout(0, 8))
        panel.isOpaque = false
        panel.border = JBUI.Borders.emptyTop(15)
        panel.add(labelContainer, BorderLayout.NORTH)
        panel.add(bar, BorderLayout.CENTER)
        return panel
    }

    private fun createCopyableLabel(text: String): JPanel {
        val panel = JPanel(BorderLayout(8, 0))
        panel.isOpaque = false
        val label = JBLabel(text).apply {
            font = UIUtil.getLabelFont(UIUtil.FontSize.SMALL)
            toolTipText = text
            // Simple truncation if text is too long (Dn names can be huge)
            if (text.length > 80) {
                this.text = text.substring(0, 77) + "..."
            }
        }
        val copyAction = ActionLink("Copy").apply {
            addActionListener {
                CopyPasteManager.getInstance().setContents(StringSelection(text))
            }
        }.apply {
            font = UIUtil.getLabelFont(UIUtil.FontSize.SMALL).deriveFont(Font.BOLD)
        }
        
        panel.add(label, BorderLayout.CENTER)
        panel.add(copyAction, BorderLayout.EAST)
        return panel
    }

    private fun Date.toFormattedString(): String {
        val cal = Calendar.getInstance()
        cal.time = this
        val year = cal.get(Calendar.YEAR)
        val month = cal.get(Calendar.MONTH) + 1
        val day = cal.get(Calendar.DAY_OF_MONTH)
        return "$year-$month-$day"
    }

    fun displayError(message: String) {
        render(requested.get(), isResult = true) {
            statusLabel.text = "Error loading certificate"
            statusLabel.foreground = UIUtil.getErrorForeground()
            scrollContent.removeAll()
            
            val errorPanel = JPanel(BorderLayout())
            errorPanel.isOpaque = false
            errorPanel.border = JBUI.Borders.empty(20)
            errorPanel.add(JBLabel(message).apply {
                foreground = UIUtil.getErrorForeground()
                horizontalAlignment = SwingConstants.CENTER
            })
            
            scrollContent.add(errorPanel, BorderLayout.NORTH)
            content.revalidate()
            content.repaint()
        }
    }

    fun displayCertificate(cert: X509Certificate) {
        displayCertificates(listOf(cert))
    }

    // Custom UI Components for "Fluid" look
    private class RoundedPanel(val radius: Int) : JPanel(BorderLayout()) {
        init {
            isOpaque = false
        }
        override fun paintComponent(g: Graphics) {
            val g2 = g.create() as Graphics2D
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
            g2.color = background
            g2.fill(RoundRectangle2D.Float(0f, 0f, width.toFloat(), height.toFloat(), radius.toFloat(), radius.toFloat()))
            g2.dispose()
        }
    }

    private class RoundedBadge(text: String, icon: javax.swing.Icon, private val color: Color) : JPanel(BorderLayout(5, 0)) {
        init {
            isOpaque = false
            border = JBUI.Borders.empty(4, 10)
            val label = JBLabel(text.uppercase(), icon, SwingConstants.CENTER).apply {
                foreground = color
                font = UIUtil.getLabelFont(UIUtil.FontSize.SMALL).deriveFont(Font.BOLD)
            }
            add(label, BorderLayout.CENTER)
        }

        override fun paintComponent(g: Graphics) {
            val g2 = g.create() as Graphics2D
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
            g2.color = Color(color.red, color.green, color.blue, 30) // Transparent soft background
            g2.fill(RoundRectangle2D.Float(0f, 0f, width.toFloat(), height.toFloat(), 12f, 12f))
            g2.dispose()
        }
    }

    private companion object {
        const val SHOW_ASN1 = "Show ASN.1 structure"
        const val HIDE_ASN1 = "Hide ASN.1 structure"
        const val MAX_REVOKED_ROWS = 50
        const val EMPTY_KEYSTORE =
            "The keystore opened, but Java finds no certificates in it. Java trusts no certificate when it uses this file as a truststore."
        const val UNMARKED_CERTIFICATES =
            "If it was made with <code>openssl pkcs12 -export -nokeys</code>, Java ignores its certificates because they are not marked as trusted. " +
                "Create it again with one of these commands (<code>-jdktrust</code> needs OpenSSL 3.2 or later):"
    }
}

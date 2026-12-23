package com.architect.certviewer.settings

import com.architect.certviewer.model.Validity
import com.intellij.openapi.components.BaseState
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.SimplePersistentStateComponent
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage
import com.intellij.openapi.components.service
import com.intellij.openapi.project.Project

class CertViewSettingsState : BaseState() {
    var ratingPromptEnabled by property(true)

    /** "Expiring soon" threshold for the validity banner and the Certificate Radar. */
    var expiringDays by property(Validity.DEFAULT_EXPIRING_DAYS)
    var radarScanOnOpen by property(true)

    /** Radar notice for public TLS certificates that still assert clientAuth (Chrome Root Program Policy 1.8 §1.3.2). */
    var radarClientAuthNotice by property(true)
    var remoteHostsScanOnOpen by property(false)
}

class RadarProjectSettingsState : BaseState() {
    /** Glob patterns, relative to the project directory, that the Certificate Radar skips. */
    var exclusions by list<String>()
}

@Service(Service.Level.PROJECT)
@State(name = "CertViewRadar", storages = [Storage("certview.xml")])
class RadarProjectSettings : SimplePersistentStateComponent<RadarProjectSettingsState>(RadarProjectSettingsState()) {
    companion object {
        fun getInstance(project: Project): RadarProjectSettings = project.service()
    }
}

@Service(Service.Level.APP)
@State(name = "CertViewSettings", storages = [Storage("certview.xml")])
class CertViewSettings : SimplePersistentStateComponent<CertViewSettingsState>(CertViewSettingsState()) {
    override fun loadState(state: CertViewSettingsState) {
        state.expiringDays = Validity.normalizeExpiringDays(state.expiringDays)
        super.loadState(state)
    }

    companion object {
        fun getInstance(): CertViewSettings = service()
    }
}

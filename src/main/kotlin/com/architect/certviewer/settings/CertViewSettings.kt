package com.architect.certviewer.settings

import com.intellij.openapi.components.BaseState
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.SimplePersistentStateComponent
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage
import com.intellij.openapi.components.service

class CertViewSettingsState : BaseState() {
    var ratingPromptEnabled by property(true)
}

@Service(Service.Level.APP)
@State(name = "CertViewSettings", storages = [Storage("certview.xml")])
class CertViewSettings : SimplePersistentStateComponent<CertViewSettingsState>(CertViewSettingsState()) {
    companion object {
        fun getInstance(): CertViewSettings = service()
    }
}

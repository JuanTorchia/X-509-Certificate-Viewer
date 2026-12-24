package com.architect.certviewer.rating

import com.intellij.notification.Notification
import com.intellij.notification.Notifications
import com.intellij.openapi.util.JDOMUtil
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.util.xmlb.XmlSerializer
import java.time.Duration
import java.time.Instant
import java.time.LocalDate

class RatingPromptTest : BasePlatformTestCase() {
    private val shown = mutableListOf<Notification>()

    override fun setUp() {
        super.setUp()
        project.messageBus.connect(testRootDisposable).subscribe(Notifications.TOPIC, object : Notifications {
            override fun notify(notification: Notification) {
                if (notification.groupId == RatingPrompt.NOTIFICATION_GROUP) shown += notification
            }
        })
    }

    fun testStoredDoneIsNeverPromptedAgain() {
        val prompt = session(storedXml(useDays = 40, promptCount = 1, done = true))

        prompt.onSuccessfulView(project)

        assertEmpty(shown)
        assertTrue(prompt.state.done)
        assertEquals(1, prompt.state.promptCount)
    }

    fun testStoredStateBetweenOldAndNewThresholdsIsPromptedOnceUntilDone() {
        val prompt = session(storedXml(useDays = 2, promptCount = 0, done = false))

        prompt.onSuccessfulView(project)
        prompt.onSuccessfulView(project)
        assertEquals(1, shown.size)

        prompt.answer(RatingAnswer.NEVER)
        val restarted = session(JDOMUtil.write(XmlSerializer.serialize(prompt.state)))
        restarted.onSuccessfulView(project)

        assertEquals(1, shown.size)
        assertTrue(restarted.state.done)
    }

    private fun session(xml: String) = RatingPrompt().apply {
        loadState(XmlSerializer.deserialize(JDOMUtil.load(xml), RatingPromptState::class.java))
    }

    private fun storedXml(useDays: Int, promptCount: Int, done: Boolean) = """
        <component name="CertViewRatingPrompt">
          <option name="firstUseAt" value="${Instant.now().minus(Duration.ofDays(8)).toEpochMilli()}" />
          <option name="lastUseDay" value="${LocalDate.now().minusDays(1)}" />
          <option name="useDays" value="$useDays" />
          <option name="promptCount" value="$promptCount" />
          <option name="done" value="$done" />
        </component>
    """.trimIndent()
}

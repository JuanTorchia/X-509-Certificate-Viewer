package com.architect.certviewer.rating

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Duration
import java.time.Instant
import java.time.LocalDate

class RatingPromptPolicyTest {
    private val start = Instant.parse("2026-01-01T10:00:00Z")
    private val startDay = LocalDate.parse("2026-01-01")

    @Test
    fun countsEachDayOnce() {
        var state = RatingPromptPolicy.recordUse(RatingState(), start, startDay)
        state = RatingPromptPolicy.recordUse(state, start.plusSeconds(60), startDay)

        assertEquals(1, state.useDays)
        assertEquals(start, state.firstUseAt)
    }

    @Test
    fun waitsForFiveDaysOfUseAndTwoWeeks() {
        val used = usedOn(5)

        assertFalse(RatingPromptPolicy.shouldPrompt(used, isFirstSession = false, promptedThisSession = false, now = start.plus(Duration.ofDays(13))))
        assertTrue(RatingPromptPolicy.shouldPrompt(used, isFirstSession = false, promptedThisSession = false, now = start.plus(Duration.ofDays(14))))
        assertFalse(RatingPromptPolicy.shouldPrompt(usedOn(4), isFirstSession = false, promptedThisSession = false, now = start.plus(Duration.ofDays(30))))
    }

    @Test
    fun neverInTheFirstSessionOrTwiceInOne() {
        val now = start.plus(Duration.ofDays(20))

        assertFalse(RatingPromptPolicy.shouldPrompt(usedOn(5), isFirstSession = true, promptedThisSession = false, now = now))
        assertFalse(RatingPromptPolicy.shouldPrompt(usedOn(5), isFirstSession = false, promptedThisSession = true, now = now))
    }

    @Test
    fun laterSnoozesAndTheSecondPromptIsTheLast() {
        var now = start.plus(Duration.ofDays(20))
        var state = RatingPromptPolicy.applyAnswer(usedOn(5), RatingAnswer.LATER, now)

        assertFalse(RatingPromptPolicy.shouldPrompt(state, false, false, now.plus(Duration.ofDays(29))))
        now = now.plus(Duration.ofDays(30))
        assertTrue(RatingPromptPolicy.shouldPrompt(state, false, false, now))

        state = RatingPromptPolicy.applyAnswer(state, RatingAnswer.DISMISSED, now)
        assertFalse(RatingPromptPolicy.shouldPrompt(state, false, false, now.plus(Duration.ofDays(365))))
    }

    @Test
    fun rateStarAndNeverStopForGood() {
        val now = start.plus(Duration.ofDays(20))
        for (answer in listOf(RatingAnswer.RATE, RatingAnswer.STAR, RatingAnswer.NEVER)) {
            val state = RatingPromptPolicy.applyAnswer(usedOn(5), answer, now)
            assertTrue(state.done)
            assertFalse(RatingPromptPolicy.shouldPrompt(state, false, false, now.plus(Duration.ofDays(365))))
        }
    }

    private fun usedOn(days: Int): RatingState = (0 until days).fold(RatingState()) { state, day ->
        RatingPromptPolicy.recordUse(state, start.plus(Duration.ofDays(day.toLong())), startDay.plusDays(day.toLong()))
    }
}

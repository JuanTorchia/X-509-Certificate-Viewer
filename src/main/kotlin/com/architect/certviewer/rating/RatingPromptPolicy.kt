package com.architect.certviewer.rating

import java.time.Duration
import java.time.Instant
import java.time.LocalDate

/** Persisted prompt state. Mirrors the CertView VS Code rating prompt. */
data class RatingState(
    val firstUseAt: Instant? = null,
    val lastUseDay: LocalDate? = null,
    val useDays: Int = 0,
    val promptCount: Int = 0,
    val snoozedUntil: Instant? = null,
    val done: Boolean = false,
)

enum class RatingAnswer { RATE, STAR, LATER, NEVER, DISMISSED }

object RatingPromptPolicy {
    /** Distinct days with a successfully displayed file required before asking. */
    const val MIN_USE_DAYS = 5
    const val MIN_DAYS_SINCE_FIRST_USE = 14L
    const val SNOOZE_DAYS = 30L
    const val MAX_PROMPTS = 2

    fun recordUse(state: RatingState, now: Instant, today: LocalDate): RatingState {
        if (state.lastUseDay == today) return state
        return state.copy(firstUseAt = state.firstUseAt ?: now, lastUseDay = today, useDays = state.useDays + 1)
    }

    fun shouldPrompt(state: RatingState, isFirstSession: Boolean, promptedThisSession: Boolean, now: Instant): Boolean {
        if (isFirstSession || promptedThisSession) return false
        if (state.done || state.promptCount >= MAX_PROMPTS) return false
        val firstUse = state.firstUseAt ?: return false
        if (state.useDays < MIN_USE_DAYS) return false
        if (Duration.between(firstUse, now) < Duration.ofDays(MIN_DAYS_SINCE_FIRST_USE)) return false
        return state.snoozedUntil == null || now >= state.snoozedUntil
    }

    fun applyAnswer(state: RatingState, answer: RatingAnswer, now: Instant): RatingState {
        val shown = state.copy(promptCount = state.promptCount + 1)
        return when (answer) {
            RatingAnswer.RATE, RatingAnswer.STAR, RatingAnswer.NEVER -> shown.copy(done = true)
            RatingAnswer.LATER, RatingAnswer.DISMISSED -> shown.copy(snoozedUntil = now + Duration.ofDays(SNOOZE_DAYS))
        }
    }
}

package com.iplay.androidtvaudio

import org.junit.Assert.assertEquals
import org.junit.Test

class AudioBacklogTest {
    private fun AudioBacklog.feed(depths: List<Int>) = depths.sumOf { excess(it) }

    @Test
    fun `a backlog that never drains is skipped down to the packets we keep`() {
        val skipped = AudioBacklog().feed(List(AudioBacklog.WINDOW) { 110 })
        assertEquals(110 - AudioBacklog.KEEP, skipped)
    }

    @Test
    fun `bursts that drain on their own are left alone`() {
        val burst = (20 downTo 0).toList() + List(AudioBacklog.WINDOW) { 2 }
        assertEquals(0, AudioBacklog().feed(burst + burst + burst))
    }

    @Test
    fun `an earlier quiet spell does not hide a later backlog`() {
        val backlog = AudioBacklog()
        assertEquals(0, backlog.feed(List(AudioBacklog.WINDOW) { 0 }))
        assertEquals(40 - AudioBacklog.KEEP, backlog.feed(List(AudioBacklog.WINDOW) { 40 }))
    }
}

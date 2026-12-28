package com.iplay.androidtvaudio

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** Checks every res/values-xx/strings.xml against the English defaults. */
class TranslationsTest {

    private val res = File("src/main/res")

    private fun strings(dir: File): Map<String, String> {
        val nodes = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(File(dir, "strings.xml")).getElementsByTagName("string")
        return (0 until nodes.length).associate {
            nodes.item(it).attributes.getNamedItem("name").nodeValue to nodes.item(it).textContent
        }
    }

    private fun placeholders(s: String) = Regex("%\\d+\\$[sd]").findAll(s).map { it.value }.toSortedSet()

    @Test
    fun `translations only use known keys and keep their placeholders`() {
        val english = strings(File(res, "values"))
        val translated = res.listFiles { f -> f.name.startsWith("values-") && File(f, "strings.xml").exists() }!!
        assertTrue("no translations found in ${res.absolutePath}", translated.isNotEmpty())
        for (dir in translated) for ((key, text) in strings(dir)) {
            val default = english[key]
            assertTrue("${dir.name}: '$key' has no English default", default != null)
            assertEquals("${dir.name}: placeholders of '$key'", placeholders(default!!), placeholders(text))
        }
    }
}

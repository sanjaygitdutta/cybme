package com.cybme.app.data.remote

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class SafeThreatNetworkParsersTest {

    private val client = SafeThreatNetworkClient()

    @Test
    fun extractsDomainsFromAllLiveThreatFeedFormats() {
        assertEquals("cairo-ledger.pages.dev", client.extractDomainFromFeedLine("https://cairo-ledger.pages.dev/login"))
        assertEquals("twomensnap.com", client.extractDomainFromFeedLine("https://www.twomensnap.com/Korea.html"))
        assertEquals("evil-domain.xyz", client.extractDomainFromFeedLine("evil-domain.xyz"))
        assertEquals("scam-site.top", client.extractDomainFromFeedLine("0.0.0.0 scam-site.top"))
        assertNull(client.extractDomainFromFeedLine("# Title: Online Malicious Domains Blocklist"))
        assertNull(client.extractDomainFromFeedLine(""))
    }

    @Test
    fun parsesRealXposedOrNotBreachedAndCleanResponses() {
        val breachedJson = """
            {
              "ExposedBreaches": {
                "breaches_details": [
                  {
                    "breach": "Neogen",
                    "xposed_date": "2026",
                    "xposed_data": "Email addresses;Phone numbers;Names",
                    "details": "Corporate contact records exposed."
                  }
                ]
              }
            }
        """.trimIndent()

        val breaches = client.parseXposedOrNotResponse(breachedJson)
        assertEquals(1, breaches.size)
        assertEquals("Neogen", breaches[0].name)
        assertEquals(listOf("Email addresses", "Phone numbers", "Names"), breaches[0].exposedData)

        val cleanJson = """{"BreachMetrics":null,"ExposedBreaches":null}"""
        assertTrue(client.parseXposedOrNotResponse(cleanJson).isEmpty())
    }

    @Test
    fun parsesRdapDomainAgeForBothUtcZAndOffsetDates() {
        val fixedNow = Instant.parse("2026-12-02T00:00:00Z")

        val rdapIn = """
            {"events":[{"eventAction":"registration","eventDate":"2026-11-22T00:00:00.000Z"}]}
        """.trimIndent()
        assertEquals(10, client.parseRdapDomainAgeDays(rdapIn, fixedNow))

        val rdapOffset = """
            {"events":[{"eventAction":"registration","eventDate":"2026-11-27T00:00:00+00:00"}]}
        """.trimIndent()
        assertEquals(5, client.parseRdapDomainAgeDays(rdapOffset, fixedNow))
    }

    @Test
    fun parsesCoalitionAgainstStalkerwareYamlPackages() {
        val yaml = """
            - name: TheTruthSpy
              type: stalkerware
              packages:
              - com.aps.spy
              - com.truth.tracker
            - name: mSpy
              packages:
              - com.mspy.agent
        """.trimIndent()
        val map = client.parseStalkerwareYamlPackages(yaml)
        assertEquals("TheTruthSpy", map["com.aps.spy"])
        assertEquals("TheTruthSpy", map["com.truth.tracker"])
        assertEquals("mSpy", map["com.mspy.agent"])
    }

    @Test
    fun upgradesKnownHttpShortenersToHttpsSafely() {
        assertEquals("https://bit.ly/3xyz", client.upgradeShortenerToHttps("http://bit.ly/3xyz"))
        assertEquals("https://tinyurl.com/abc", client.upgradeShortenerToHttps("http://tinyurl.com/abc"))
        assertEquals("http://example.com/test", client.upgradeShortenerToHttps("http://example.com/test"))
    }
}

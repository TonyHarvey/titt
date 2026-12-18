package com.titt.hub

import android.graphics.Bitmap
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsNodeInteractionCollection
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasProgressBarRangeInfo
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.titt.hub.data.Hub
import com.titt.hub.data.Store
import com.titt.hub.data.arr
import com.titt.hub.data.num
import com.titt.hub.data.str
import kotlinx.coroutines.runBlocking
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Opens every screen of the app against a hub (the demo hub, or the demo hub replaying a real hub's test snapshot),
 * saves a screenshot of each, and checks that:
 *  - no screen shows a load error (ErrorBox) and the app doesn't crash,
 *  - the Alerts screen shows as many alerts as the hub's /alerts answer,
 *  - every machine the hub lists is on the Machines screen,
 *  - each machine opened shows its name.
 *
 * Arguments (adb shell am instrument -e name value): hub (default http://10.0.2.2:8099), user, password,
 * mode (a label for the screenshots, e.g. light or dark), machines (how many machines to open, default 4).
 * Screenshots and tour.txt go to the app's files/tour/<mode>/ (read them with adb exec-out run-as com.titt.hub ...).
 */
@RunWith(AndroidJUnit4::class)
class AppTourTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val args = InstrumentationRegistry.getArguments()
    private val hub = args.getString("hub") ?: "http://10.0.2.2:8099"
    private val mode = args.getString("mode") ?: "light"
    private val problems = mutableListOf<String>()
    private val log = StringBuilder()
    private val out by lazy {
        File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "tour/$mode").apply { deleteRecursively(); mkdirs() }
    }
    private var shot = 0

    private fun note(s: String) { log.append(s).append('\n'); android.util.Log.i("AppTour", s) }
    private fun problem(s: String) { problems += s; note("PROBLEM: $s") }

    private fun nodes(m: androidx.compose.ui.test.SemanticsMatcher): SemanticsNodeInteractionCollection =
        rule.onAllNodes(m, useUnmergedTree = true)

    private fun has(m: androidx.compose.ui.test.SemanticsMatcher) = nodes(m).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(what: String, ms: Long = 30_000, cond: () -> Boolean): Boolean = try {
        rule.waitUntil(ms) { cond() }; true
    } catch (e: Throwable) { problem("timed out waiting for $what"); false }

    /** Waits for the screen to finish loading, then checks for error boxes and saves a screenshot. */
    private fun settle(name: String) {
        rule.waitForIdle()
        waitFor("$name to load", 45_000) { !has(hasProgressBarRangeInfo(ProgressBarRangeInfo.Indeterminate)) }
        Thread.sleep(400)
        rule.waitForIdle()
        nodes(hasTestTag("error")).fetchSemanticsNodes().forEach { n ->
            val t = n.config.getOrNull(SemanticsProperties.Text)?.joinToString(" ") { it.text }
                ?: n.children.joinToString(" ") { c -> c.config.getOrNull(SemanticsProperties.Text)?.joinToString(" ") { it.text } ?: "" }
            problem("$name shows an error: ${t.ifBlank { "(error box)" }}")
        }
        screenshot(name)
    }

    private fun screenshot(name: String) {
        val bmp: Bitmap? = InstrumentationRegistry.getInstrumentation().uiAutomation.takeScreenshot()
        if (bmp == null) { note("no screenshot for $name"); return }
        shot++
        val f = File(out, "%02d-%s.png".format(shot, name.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-').take(50)))
        f.outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 90, it) }
        note("screenshot ${f.name}")
    }

    private fun scrollShot(name: String) {
        val s = nodes(hasScrollToNodeAction()).fetchSemanticsNodes()
        if (s.isEmpty()) return
        rule.onAllNodes(hasScrollToNodeAction())[0].performTouchInput { swipeUp() }
        rule.waitForIdle(); Thread.sleep(300)
        screenshot("$name (scrolled)")
    }

    private fun tab(label: String) {
        rule.onAllNodes(hasText(label) and hasClickAction()).let { n ->
            if (n.fetchSemanticsNodes().isEmpty()) {
                // bottom bar items merge icon + label: the clickable node holds the text in its merged tree
                rule.onAllNodesWithText(label)[0].performClick()
            } else n[n.fetchSemanticsNodes().size - 1].performClick()
        }
    }

    private fun clickText(t: String): Boolean {
        // the screen we came back to may still be loading (More's customer list loads after the page appears)
        try { rule.waitUntil(15_000) { rule.onAllNodesWithText(t).fetchSemanticsNodes().isNotEmpty() } } catch (_: Throwable) { }
        val n = rule.onAllNodesWithText(t)
        if (n.fetchSemanticsNodes().isEmpty()) {
            val list = rule.onAllNodes(hasScrollToNodeAction())
            if (list.fetchSemanticsNodes().isEmpty()) return false
            try { list[0].performScrollToNode(hasText(t)) } catch (e: Throwable) { return false }
        }
        rule.onAllNodesWithText(t)[0].performClick()
        return true
    }

    // Espresso.pressBack waits for the window to stop requesting layout, which a Compose screen with a spinner never
    // does, so press Back through the activity instead.
    private fun back() {
        rule.runOnUiThread { rule.activity.onBackPressedDispatcher.onBackPressed() }
        rule.waitForIdle()
    }

    private fun signIn() {
        if (Store.signedIn) { note("already signed in to ${Store.hubUrl}"); return }
        waitFor("the setup screen") { has(hasSetTextAction()) }
        screenshot("setup")
        rule.onAllNodes(hasSetTextAction())[0].performTextReplacement(hub)
        rule.onAllNodes(hasText("Next") and hasClickAction())[0].performClick()
        waitFor("the sign-in step") { nodes(hasSetTextAction()).fetchSemanticsNodes().size >= 2 }
        val fields = rule.onAllNodes(hasSetTextAction())
        fields[0].performTextReplacement(args.getString("user") ?: "admin")
        fields[1].performTextReplacement(args.getString("password") ?: "demo")
        screenshot("sign in")
        rule.onAllNodes(hasText("Sign in") and hasClickAction()).let { it[it.fetchSemanticsNodes().size - 1].performClick() }
        if (!waitFor("sign-in to finish", 30_000) { Store.signedIn }) {
            screenshot("sign in failed"); fail("Couldn't sign in to $hub:\n$log")
        }
        note("signed in to $hub")
    }

    @Test
    fun tour() {
        try {
            signIn()
            // ---- Today
            waitFor("the Today screen") { rule.onAllNodesWithText("Today").fetchSemanticsNodes().isNotEmpty() }
            settle("today")
            scrollShot("today")

            // ---- Alerts: the count matches the hub
            tab("Alerts")
            settle("alerts")
            val alerts = runBlocking { Hub.get("/alerts") }.arr("alerts")
            val want = if (alerts.isEmpty()) "None firing" else "${alerts.size} firing"
            if (rule.onAllNodesWithText(want).fetchSemanticsNodes().isEmpty()) problem("Alerts screen doesn't say \"$want\"")
            note("alerts: ${alerts.size}")
            scrollShot("alerts")

            // ---- Machines: every machine the hub lists is there
            tab("Machines")
            settle("machines")
            val ms = runBlocking { Hub.get("/machines") }.arr("machines")
            note("machines: ${ms.size}")
            ms.take(80).forEach { m ->
                val name = m.str("name")
                try {
                    rule.onAllNodes(hasScrollToNodeAction())[0].performScrollToNode(hasText(name))
                } catch (e: Throwable) { problem("machine $name is missing from the Machines screen") }
            }
            rule.onAllNodes(hasScrollToNodeAction())[0].performScrollToNode(hasText("Find a machine"))

            // ---- a few machines: one down, one with alerts, healthy ones
            val n = (args.getString("machines") ?: "4").toIntOrNull() ?: 4
            val pick = (ms.filter { it.str("up") != "true" }.take(1) + ms.filter { it.str("up") == "true" && (it.num("alerts") ?: 0.0) > 0 }.take(2) +
                ms.filter { it.str("up") == "true" }).distinctBy { it.str("customer") + "|" + it.str("machine") }.take(n)
            pick.forEachIndexed { i, m ->
                val name = m.str("name")
                if (!clickText(name)) { problem("couldn't open machine $name"); return@forEachIndexed }
                settle("machine $name")
                if (rule.onAllNodesWithText(name, substring = true).fetchSemanticsNodes().isEmpty()) problem("machine screen for $name doesn't show its name")
                scrollShot("machine $name")
                if (i == 0) {   // the hub pages behind the machine screen, once
                    for (row in listOf("Full health", "Every fix", "Disk space", "Logs", "Activity", "Performance")) {
                        if (!clickText(row)) { note("no '$row' row on $name"); continue }
                        settle("machine $name $row")
                        back()
                    }
                }
                back()
                settle("machines after $name")
            }

            // ---- More and the hub pages it opens
            tab("More")
            settle("more")
            scrollShot("more")
            val custs = runBlocking { Hub.get("/me") }.arr("customers")
            for (row in listOf("Overview", "Settings") + custs.take(3).map { it.str("label") }) {
                if (!clickText(row)) { problem("no '$row' on More"); continue }
                settle("page $row")
                scrollShot("page $row")
                back()
            }
        } catch (e: Throwable) {
            problem("the tour stopped: ${e.javaClass.simpleName}: ${e.message?.take(300)}")
            try { screenshot("stopped") } catch (_: Throwable) { }
        } finally {
            File(out, "tour.txt").writeText(log.toString())
        }
        if (problems.isNotEmpty()) fail("${problems.size} problem(s) in $mode mode:\n" + problems.joinToString("\n"))
    }
}

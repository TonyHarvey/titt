package com.titt.hub

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.material.icons.filled.MoreHoriz
import androidx.compose.material.icons.filled.NotificationsNone
import androidx.compose.material.icons.filled.WbSunny
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import kotlinx.coroutines.launch
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.titt.hub.data.Store
import com.titt.hub.push.AlertService
import com.titt.hub.ui.AlertsScreen
import com.titt.hub.ui.MachineScreen
import com.titt.hub.ui.MachinesScreen
import com.titt.hub.ui.MoreScreen
import com.titt.hub.ui.SetupScreen
import com.titt.hub.ui.Titt
import com.titt.hub.ui.TittTheme
import com.titt.hub.ui.TodayScreen
import com.titt.hub.ui.TvScreen

class MainActivity : ComponentActivity() {
    private var pending by mutableStateOf<Pair<String, String>?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT))
        pending = target(intent)
        val tv = getSystemService(android.app.UiModeManager::class.java).currentModeType == android.content.res.Configuration.UI_MODE_TYPE_TELEVISION
        if (tv) window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        setContent { TittTheme(tv) { if (tv) TvApp() else App(pending) { pending = null } } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        pending = target(intent)
    }

    private fun target(i: Intent?): Pair<String, String>? {
        // app 1.6.0: an incident notification opens its timeline page
        i?.getStringExtra(EXTRA_PATH)?.let { if (it.startsWith("/")) return PAGE to it }
        val c = i?.getStringExtra(EXTRA_CUSTOMER) ?: return null
        val m = i.getStringExtra(EXTRA_MACHINE) ?: return null
        return c to m
    }

    companion object {
        const val EXTRA_CUSTOMER = "customer"
        const val EXTRA_MACHINE = "machine"
        const val EXTRA_PATH = "path"
        /** pending.first for a hub page (pending.second is its address) instead of a machine */
        const val PAGE = "\u0000page"
    }
}

private val TV_TABS = listOf(
    Tab("dash", "Dashboard", Icons.Filled.Dashboard),
    Tab("today", "Today", Icons.Filled.WbSunny),
    Tab("alerts", "Alerts", Icons.Filled.NotificationsNone),
    Tab("machines", "Machines", Icons.Filled.Computer),
    Tab("more", "More", Icons.Filled.MoreHoriz),
)

/**
 * Android TV: sign in once, then the wall dashboard with a menu down the left. The remote's arrows move between
 * the menu, tiles, rows and buttons; OK opens; Back goes back. Every phone screen (machines, fixes, ignore, Ask,
 * customers, settings) works here too, laid out wider and darker.
 */
@Composable
private fun TvApp() {
    var signedIn by remember { mutableStateOf(Store.signedIn) }
    if (!signedIn) { SetupScreen { signedIn = true }; return }
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val nav = rememberNavController()
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    var refresh by remember { androidx.compose.runtime.mutableIntStateOf(0) }
    val openTab: (String) -> Unit = { t -> nav.navigate(t) { popUpTo("dash") { saveState = true }; launchSingleTop = true; restoreState = true } }
    val router = remember(nav) {
        com.titt.hub.ui.Router(
            openPage = { h -> nav.navigate("page?path=" + Uri.encode(h)) },
            openMachine = { c, m -> nav.openMachine(c, m) },
            openTab = openTab,
            download = { h -> scope.launch { com.titt.hub.ui.Router.downloadAndOpen(ctx, h) } },
            external = { h -> try { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(h))) } catch (_: Exception) { } },
            openPerf = { c, m -> nav.navigate("perf/${Uri.encode(c)}/${Uri.encode(m)}") },
        )
    }
    val entry by nav.currentBackStackEntryAsState()
    val route = entry?.destination?.route ?: "dash"
    androidx.compose.foundation.layout.Row(Modifier.fillMaxSize()) {
        NavigationRail(containerColor = Titt.Ink, header = { com.titt.hub.ui.Logo(Modifier.padding(vertical = 16.dp)) },
            modifier = Modifier.fillMaxHeight()) {
            TV_TABS.forEach { t ->
                NavigationRailItem(
                    selected = route == t.route,
                    onClick = { openTab(t.route) },
                    icon = { Icon(t.icon, contentDescription = null) },
                    label = { Text(t.label) },
                    colors = NavigationRailItemDefaults.colors(selectedIconColor = Titt.Teal, selectedTextColor = Titt.Teal,
                        unselectedIconColor = Color(0xFFA9B2C3), unselectedTextColor = Color(0xFFA9B2C3), indicatorColor = Titt.Teal.copy(alpha = 0.18f))
                )
            }
            androidx.compose.foundation.layout.Spacer(Modifier.weight(1f))
            NavigationRailItem(selected = false, onClick = { refresh++ }, icon = { Icon(Icons.Filled.Refresh, contentDescription = null) },
                label = { Text("Refresh") },
                colors = NavigationRailItemDefaults.colors(unselectedIconColor = Color(0xFFA9B2C3), unselectedTextColor = Color(0xFFA9B2C3)))
        }
        androidx.compose.runtime.CompositionLocalProvider(com.titt.hub.ui.LocalRouter provides router, com.titt.hub.ui.LocalRefresh provides refresh) {
            Box(Modifier.weight(1f).fillMaxHeight()) {
                NavHost(nav, startDestination = "dash") {
                    composable("dash") { TvScreen({ c, m -> nav.openMachine(c, m) }, openTab) }
                    composable("today") { TodayScreen { c, m -> nav.openMachine(c, m) } }
                    composable("alerts") { AlertsScreen { c, m -> nav.openMachine(c, m) } }
                    composable("machines") { MachinesScreen { c, m -> nav.openMachine(c, m) } }
                    composable("more") { MoreScreen { signedIn = false } }
                    composable("page?path={path}", arguments = listOf(navArgument("path") { type = NavType.StringType; defaultValue = "/" })) { e ->
                        com.titt.hub.ui.PageScreen(e.arguments?.getString("path") ?: "/", { nav.popBackStack() })
                    }
                    composable("machine/{c}/{m}", arguments = listOf(navArgument("c") { type = NavType.StringType }, navArgument("m") { type = NavType.StringType })) { e ->
                        MachineScreen(e.arguments?.getString("c") ?: "", e.arguments?.getString("m") ?: "") { nav.popBackStack() }
                    }
                    composable("perf/{c}/{m}", arguments = listOf(navArgument("c") { type = NavType.StringType }, navArgument("m") { type = NavType.StringType })) { e ->
                        com.titt.hub.ui.PerfScreen(e.arguments?.getString("c") ?: "", e.arguments?.getString("m") ?: "") { nav.popBackStack() }
                    }
                }
            }
        }
    }
}

private data class Tab(val route: String, val label: String, val icon: ImageVector)
private val TABS = listOf(
    Tab("today", "Today", Icons.Filled.WbSunny),
    Tab("alerts", "Alerts", Icons.Filled.NotificationsNone),
    Tab("machines", "Machines", Icons.Filled.Computer),
    Tab("more", "More", Icons.Filled.MoreHoriz),
)

fun NavHostController.openMachine(c: String, m: String) = navigate("machine/${Uri.encode(c)}/${Uri.encode(m)}")

@Composable
private fun App(pending: Pair<String, String>?, consumed: () -> Unit) {
    var signedIn by remember { mutableStateOf(Store.signedIn) }
    if (!signedIn) {
        SetupScreen { signedIn = true }
        return
    }
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val askNotify = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= 33) askNotify.launch(Manifest.permission.POST_NOTIFICATIONS)
        if (Store.notifyOn) AlertService.start(ctx)
    }
    val nav = rememberNavController()
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val router = remember(nav) {
        com.titt.hub.ui.Router(
            openPage = { h -> nav.navigate("page?path=" + Uri.encode(h)) },
            openMachine = { c, m -> nav.openMachine(c, m) },
            openTab = { t -> nav.navigate(t) { popUpTo("today") { saveState = true }; launchSingleTop = true; restoreState = true } },
            download = { h -> scope.launch { com.titt.hub.ui.Router.downloadAndOpen(ctx, h) } },
            external = { h -> try { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(h))) } catch (_: Exception) { } },
            openPerf = { c, m -> nav.navigate("perf/${Uri.encode(c)}/${Uri.encode(m)}") },
        )
    }
    LaunchedEffect(pending) {
        pending?.let { (c, m) ->
            if (c == MainActivity.PAGE) nav.navigate("page?path=" + Uri.encode(m)) else nav.openMachine(c, m)
            consumed()
        }
    }
    val entry by nav.currentBackStackEntryAsState()
    val route = entry?.destination?.route ?: "today"
    Scaffold(
        bottomBar = {
            if (TABS.any { it.route == route }) NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                TABS.forEach { t ->
                    NavigationBarItem(
                        selected = route == t.route,
                        onClick = { nav.navigate(t.route) { popUpTo("today") { saveState = true }; launchSingleTop = true; restoreState = true } },
                        icon = { Icon(t.icon, contentDescription = null) },
                        label = { Text(t.label) },
                        colors = NavigationBarItemDefaults.colors(selectedIconColor = Titt.TealText, selectedTextColor = Titt.TealText, indicatorColor = Titt.Teal.copy(alpha = 0.18f))
                    )
                }
            }
        }
    ) { pad ->
        androidx.compose.runtime.CompositionLocalProvider(com.titt.hub.ui.LocalRouter provides router) {
        Box(Modifier.fillMaxSize().padding(bottom = pad.calculateBottomPadding())) {
            NavHost(nav, startDestination = "today") {
                composable("today") { TodayScreen { c, m -> nav.openMachine(c, m) } }
                composable("alerts") { AlertsScreen { c, m -> nav.openMachine(c, m) } }
                composable("machines") { MachinesScreen { c, m -> nav.openMachine(c, m) } }
                composable("more") { MoreScreen { signedIn = false } }
                composable("page?path={path}", arguments = listOf(navArgument("path") { type = NavType.StringType; defaultValue = "/" })) { e ->
                    com.titt.hub.ui.PageScreen(e.arguments?.getString("path") ?: "/", { nav.popBackStack() })
                }
                composable("machine/{c}/{m}", arguments = listOf(navArgument("c") { type = NavType.StringType }, navArgument("m") { type = NavType.StringType })) { e ->
                    MachineScreen(e.arguments?.getString("c") ?: "", e.arguments?.getString("m") ?: "") { nav.popBackStack() }
                }
                composable("perf/{c}/{m}", arguments = listOf(navArgument("c") { type = NavType.StringType }, navArgument("m") { type = NavType.StringType })) { e ->
                    com.titt.hub.ui.PerfScreen(e.arguments?.getString("c") ?: "", e.arguments?.getString("m") ?: "") { nav.popBackStack() }
                }
            }
        }
        }
    }
}

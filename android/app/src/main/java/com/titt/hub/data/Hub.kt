package com.titt.hub.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class HubError(val code: Int, message: String) : Exception(message)

/** Talks to the hub's JSON API (/api/v1). */
object Hub {
    private val json = Json { ignoreUnknownKeys = true }
    private val JSON_TYPE = "application/json; charset=utf-8".toMediaType()
    private lateinit var client: OkHttpClient
    private lateinit var longClient: OkHttpClient
    /** Buttons can run for minutes (an uninstall on every PC waits for each one), so POSTs wait up to 15 minutes. */
    private lateinit var actionClient: OkHttpClient

    fun init() {
        client = build(30)
        longClient = build(75)
        actionClient = build(900)
    }

    /** Called after the pin changes, so new connections use it. */
    fun rebuild() = init()

    /**
     * Trust: a certificate Android already trusts (a real certificate), or the exact certificate pinned on first
     * connect. The hub's own certificate is self-signed, so its name can't be checked; the pin replaces that check.
     */
    private fun build(readSecs: Long): OkHttpClient {
        val system = systemTrust()
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
                val pin = Store.certPin
                if (pin.isNotEmpty() && fingerprint(chain[0]) == pin) return
                try {
                    system.checkServerTrusted(chain, authType)
                } catch (e: CertificateException) {
                    throw CertificateException("The hub's certificate changed or isn't trusted. Check it in Settings > Hub upkeep.")
                }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = system.acceptedIssuers
        }
        val ctx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), SecureRandom()) }
        val default = javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier()
        val hv = HostnameVerifier { host, session ->
            val pin = Store.certPin
            val leaf = session.peerCertificates.firstOrNull() as? X509Certificate
            (pin.isNotEmpty() && leaf != null && fingerprint(leaf) == pin) || default.verify(host, session)
        }
        return OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(readSecs, TimeUnit.SECONDS)
            .sslSocketFactory(ctx.socketFactory, tm)
            .hostnameVerifier(hv)
            .followRedirects(false)
            .build()
    }

    private fun systemTrust(): X509TrustManager {
        val f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        f.init(null as java.security.KeyStore?)
        return f.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    fun fingerprint(c: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(c.encoded).joinToString(":") { "%02X".format(it) }

    /** Reads the certificate a hub presents, without trusting it, so the person can compare and pin it. */
    suspend fun probeCertificate(base: String): String? = withContext(Dispatchers.IO) {
        if (!base.startsWith("https://")) return@withContext null
        var seen: String? = null
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
                seen = fingerprint(chain[0])
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val ctx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), SecureRandom()) }
        val probe = OkHttpClient.Builder().connectTimeout(10, TimeUnit.SECONDS).readTimeout(10, TimeUnit.SECONDS)
            .sslSocketFactory(ctx.socketFactory, tm).hostnameVerifier { _, _ -> true }.followRedirects(false).build()
        // Only the handshake matters: nothing is sent but a ping, and the answer is not used.
        try {
            probe.newCall(Request.Builder().url(base.trimEnd('/') + "/api/v1/ping").build()).execute().close()
        } catch (e: IOException) {
            if (seen == null) throw HubError(0, "Can't reach the hub: ${e.message}")
        }
        seen
    }

    fun normalise(input: String): String {
        var u = input.trim().trimEnd('/')
        if (!u.startsWith("http://") && !u.startsWith("https://")) u = "https://$u"
        return u
    }

    suspend fun ping(base: String): JsonObject = call("GET", base.trimEnd('/') + "/api/v1/ping", null, auth = false)

    suspend fun login(base: String, user: String, password: String, code: String, device: String): JsonObject {
        val body = buildJsonObject {
            put("user", JsonPrimitive(user)); put("password", JsonPrimitive(password))
            put("code", JsonPrimitive(code)); put("device", JsonPrimitive(device))
        }
        return call("POST", base.trimEnd('/') + "/api/v1/login", body, auth = false)
    }

    suspend fun get(path: String, query: Map<String, String> = emptyMap(), long: Boolean = false): JsonObject {
        val qs = if (query.isEmpty()) "" else "?" + query.entries.joinToString("&") { (k, v) ->
            URLEncoder.encode(k, "UTF-8") + "=" + URLEncoder.encode(v, "UTF-8")
        }
        return call("GET", Store.hubUrl + "/api/v1" + path + qs, null, long = long)
    }

    /** Downloads a hub file (report PDF, documentation...) through the API. Returns (file name, content type, bytes). */
    suspend fun download(hubPath: String): Triple<String, String, ByteArray> = withContext(Dispatchers.IO) {
        val url = Store.hubUrl + "/api/v1/file?path=" + URLEncoder.encode(hubPath, "UTF-8")
        val req = Request.Builder().url(url).header("Authorization", "Bearer " + Store.token).build()
        val r = try { client.newCall(req).execute() } catch (e: IOException) { throw HubError(0, "Can't reach the hub.") }
        r.use {
            if (!it.isSuccessful) throw HubError(it.code, "Couldn't download it (HTTP ${it.code}).")
            val cd = it.header("Content-Disposition") ?: ""
            val name = Regex("filename=\"?([^\";]+)").find(cd)?.groupValues?.get(1) ?: "download"
            Triple(name, it.header("Content-Type") ?: "application/octet-stream", it.body?.bytes() ?: ByteArray(0))
        }
    }

    suspend fun post(path: String, body: JsonObject = JsonObject(emptyMap())): JsonObject =
        call("POST", Store.hubUrl + "/api/v1" + path, body)

    private suspend fun call(method: String, url: String, body: JsonObject?, auth: Boolean = true, long: Boolean = false): JsonObject =
        withContext(Dispatchers.IO) {
            val b = Request.Builder().url(url).header("Accept", "application/json")
            if (auth) b.header("Authorization", "Bearer " + Store.token)
            if (method == "POST") b.post((body ?: JsonObject(emptyMap())).toString().toRequestBody(JSON_TYPE)) else b.get()
            val resp = try {
                (if (method == "POST") actionClient else if (long) longClient else client).newCall(b.build()).execute()
            } catch (e: java.net.SocketTimeoutException) {
                throw HubError(0, if (method == "POST") "The hub is still working on it. Pull down to refresh in a few minutes to see the result."
                                  else "The hub took too long to answer. Pull down to try again.")
            } catch (e: javax.net.ssl.SSLException) {
                throw HubError(0, e.message ?: "Secure connection to the hub failed.")
            } catch (e: IOException) {
                throw HubError(0, "Can't reach the hub. On the office or home network, or connected with WireGuard?")
            }
            resp.use { r ->
                if (r.code in 300..399) {
                    val loc = r.header("Location") ?: ""
                    if (loc.contains("/login")) throw HubError(r.code, "This hub is too old for the app. On the hub, go to Settings > Hub upkeep and press Update now (needs hub 2.42.0 or later), then try again.")
                    val base = loc.substringBefore("/api")
                    throw HubError(r.code, if (loc.startsWith("https://")) "The hub wants https. Use $base as the hub address." else "The hub redirected to $base")
                }
                val text = r.body?.string() ?: ""
                val obj: JsonObject = try {
                    json.parseToJsonElement(text).jsonObject
                } catch (e: Exception) {
                    if (r.code == 404) throw HubError(404, "This hub is too old for the app. On the hub, go to Settings > Hub upkeep and press Update now, then try again.")
                    throw HubError(r.code, "The hub sent something unexpected (HTTP ${r.code}).")
                }
                if (!r.isSuccessful) {
                    val msg = obj.str("error").ifEmpty { "HTTP ${r.code}" }
                    if (r.code == 401 && auth) Store.signOut()
                    if (r.code == 404 && msg == "Not found.") throw HubError(404, "The hub needs updating for this screen. On the hub, go to Settings > Hub upkeep and press Update now, then try again.")
                    throw HubError(r.code, msg)
                }
                obj
            }
        }
}

// ---- small helpers for reading the hub's JSON
fun JsonObject.str(k: String): String = (this[k] as? JsonPrimitive)?.let { if (it.isString) it.content else if (it.content == "null") "" else it.content } ?: ""
fun JsonObject.num(k: String): Double? = (this[k] as? JsonPrimitive)?.content?.toDoubleOrNull()
fun JsonObject.bool(k: String): Boolean = (this[k] as? JsonPrimitive)?.content == "true"
fun JsonObject.obj(k: String): JsonObject = (this[k] as? JsonObject) ?: JsonObject(emptyMap())
fun JsonObject.arr(k: String): List<JsonObject> = (this[k] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { it as? JsonObject } ?: emptyList()
fun JsonObject.strs(k: String): List<String> = (this[k] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content } ?: emptyList()
fun JsonElement?.asObj(): JsonObject = (this as? JsonObject) ?: JsonObject(emptyMap())
fun Map<String, String>.toJson(): JsonObject = JsonObject(mapValues { JsonPrimitive(it.value) })
fun JsonObject.toStringMap(): Map<String, String> = entries.associate { (k, v) -> k to ((v as? JsonPrimitive)?.content ?: v.toString()) }

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Version comes from android/VERSION (e.g. 1.0.0); versionCode = 10000*major + 100*minor + patch.
val appVersion = rootProject.file("VERSION").readText().trim()
val parts = appVersion.split(".").map { it.toIntOrNull() ?: 0 } + listOf(0, 0, 0)
val appCode = parts[0] * 10000 + parts[1] * 100 + parts[2]

android {
    namespace = "com.titt.hub"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.titt.hub"
        minSdk = 26
        targetSdk = 35
        versionCode = appCode
        versionName = appVersion
        // app 1.5.0: AppTourTest opens every screen against a demo hub in an emulator (CI job "emulator").
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // The release key comes from GitHub secrets (TITT_KEYSTORE_B64 etc.), decoded by the workflow to titt-release.jks.
    val ks = rootProject.file("titt-release.jks")
    signingConfigs {
        // Optional fixed debug key (not in the repo: keep your own app/titt-debug.keystore), so builds without the
        // release secret still install over each other. Without it Gradle uses its usual ~/.android/debug.keystore.
        val dk = file("titt-debug.keystore")
        if (dk.exists()) {
            getByName("debug") {
                storeFile = dk
                storePassword = "android"
                keyAlias = "androiddebugkey"
                keyPassword = "android"
            }
        }
        if (ks.exists()) {
            create("release") {
                storeFile = ks
                storePassword = System.getenv("TITT_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("TITT_KEY_ALIAS") ?: "titt"
                keyPassword = System.getenv("TITT_KEY_PASSWORD") ?: System.getenv("TITT_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (ks.exists()) signingConfigs.getByName("release") else signingConfigs.getByName("debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.04.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.navigation:navigation-compose:2.8.9")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.security:security-crypto:1.0.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")

    androidTestImplementation(composeBom)
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.6.1")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

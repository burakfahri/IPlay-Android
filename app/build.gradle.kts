plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace   = "com.example.firetvaudio"
    compileSdk  = 34

    defaultConfig {
        applicationId = "com.example.firetvaudio"
        minSdk        = 21
        targetSdk     = 34
        versionCode   = 1
        versionName   = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    kotlinOptions {
        jvmTarget = "11"
    }

    buildFeatures {
        compose = true
    }

    composeOptions {
        kotlinCompilerExtensionVersion = "1.5.3"
    }

    lint {
        disable += "MissingTvBanner"  // banner image not needed for this dev/sideload app
        abortOnError = false
    }

    // Make sure unit tests see the main source set (for AirPlayUtils, Constants etc.)
    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            isReturnDefaultValues = true  // Return 0/null/false for uninitialised Android stubs
        }
    }
}

dependencies {
    // ── Main dependencies ─────────────────────────────────────────────────────
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.7.0")

    val composeBom = platform("androidx.compose:compose-bom:2023.10.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    // Pin material3 explicitly to 1.1.2 — HorizontalDivider requires >= 1.1.0.
    // Without this pin the BOM version can be overridden by a cached/transitive 1.0.x.
    implementation("androidx.compose.material3:material3:1.1.2")
    implementation("androidx.activity:activity-compose:1.8.2")
    debugImplementation("androidx.compose.ui:ui-tooling")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3")

    // NanoHTTPD — also needed in test scope so AirPlayHTTPServerTest can start the server
    implementation("org.nanohttpd:nanohttpd:2.3.1")

    // BouncyCastle — needed for HAP pairing (AirPlay 2):
    //   Ed25519 signing, X25519 Diffie-Hellman, SRP-6a, HKDF, ChaCha20-Poly1305.
    // Android ships a stripped BC; this replaces it with the full provider.
    implementation("org.bouncycastle:bcprov-jdk15on:1.70")

    // Media3 ExoPlayer — AirPlay video mode (URL handoff): HLS + hardware decode, fullscreen
    val media3 = "1.3.1"
    implementation("androidx.media3:media3-exoplayer:$media3")
    implementation("androidx.media3:media3-exoplayer-hls:$media3")
    implementation("androidx.media3:media3-ui:$media3")

    // ── Unit tests (JVM — no device needed) ──────────────────────────────────
    testImplementation("junit:junit:4.13.2")

    // Robolectric: run Android-API code on the JVM (used by ConstantsTest, AirPlayUtilsTest)
    testImplementation("org.robolectric:robolectric:4.11.1")

    // Mockito: mock Android system services (NsdManager, Context)
    testImplementation("org.mockito:mockito-core:5.7.0")
    testImplementation("org.mockito.kotlin:mockito-kotlin:5.2.1")

    // Kotlin coroutines test support
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.7.3")

    // ── Instrumented tests (run on device / emulator) ─────────────────────────
    androidTestImplementation("androidx.test.ext:junit:1.1.5")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.5.1")
    androidTestImplementation("androidx.test:rules:1.5.0")
    androidTestImplementation("androidx.test:runner:1.5.2")
    androidTestImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.7.3")
}

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.aegisguard.antivirus"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.aegisguard.antivirus"
        minSdk = 26
        targetSdk = 34
        versionCode = 2
        versionName = "2.0.0"
    }

    // Release signing: uses your own keystore when the ANDROID_KEYSTORE_* environment variables are set
    // (GitHub Actions secrets), otherwise falls back to the debug key so the APK still installs.
    val ks = System.getenv("ANDROID_KEYSTORE_FILE")
    signingConfigs {
        if (ks != null && file(ks).exists()) {
            create("release") {
                storeFile = file(ks)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    lint {
        checkReleaseBuilds = false   // sideloaded security app: SMS/VPN/admin permissions are intentional
        abortOnError = false
    }
}

// Ship the shared definitions file inside the APK
val copyDefs by tasks.registering(Copy::class) {
    from(rootProject.file("../definitions/signatures.json"))
    into(layout.projectDirectory.dir("src/main/assets"))
}
tasks.named("preBuild") { dependsOn(copyDefs) }
